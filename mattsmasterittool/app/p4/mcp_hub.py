"""BYO MCP Connector & Optional MMIT MCP Server Endpoint.

Provides:
- Outbound Streamable-HTTP MCP client (JSON-RPC 2.0 over HTTP/HTTPS, supporting both
  application/json and text/event-stream responses) for connecting to public or BYOK
  federal/state/local opportunity MCP servers (strictly opt-in, disabled by default,
  SSRF-guarded with bounded 5 MiB reads and 15 s timeouts).
- Offline-first JSON import (bounded 5 MiB upload returning HTTP 413 when exceeded) for
  air-gapped teams to ingest exported MCP or opportunity JSON payloads directly into
  normalized, org-scoped mcp_pull_records.
- Optional Inbound MMIT MCP Server (GET/POST /api/v1/mcp) gated by per-org opt-in config
  and SHA-256 hashed Bearer tokens, exposing 6 allowlisted read-only tools scoped strictly
  to the token's organization.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import secrets
import socket
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from .. import db as _db
from .. import keyvault
from .. import meta as _meta
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Server", "ISSO", "Auditor", "Network", "Finance")
MANAGE_ROLES = ("Server", "ISSO", "Network")

MAX_MCP_BYTES = 5 * 1024 * 1024  # 5 MiB cap for outbound responses & offline JSON imports
MAX_INBOUND_BODY_BYTES = 1 * 1024 * 1024  # 1 MiB cap for inbound JSON-RPC requests
OUTBOUND_TIMEOUT_SEC = 15.0
MCP_PROTOCOL_VERSION = "2025-03-26"

VALID_AUTH_TYPES = ("none", "bearer", "header")
HEADER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")

FORBIDDEN_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
})

DEFAULT_FIELD_MAP: dict[str, list[str]] = {
    "external_id": ["noticeId", "solicitationNumber", "id", "opportunity_id", "external_id"],
    "title": ["title", "solicitationName", "name", "opportunityTitle"],
    "agency": ["agency", "department", "fullParentPathName", "organization", "subTier"],
    "naics": ["naicsCode", "naics", "naics_code"],
    "opportunity_type": ["type", "baseType", "opportunity_type", "noticeType"],
    "due_date": ["responseDeadLine", "due_date", "close_date", "deadline", "archiveDate"],
    "url": ["uiLink", "url", "link", "href"],
    "summary": ["description", "summary", "synopsis"],
}

INBOUND_TOOLS: list[dict[str, Any]] = [
    {
        "name": "mmit_list_assets",
        "description": "List organization-scoped assets with optional search query and limit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "description": "Optional substring filter on name, IP, vendor, or OS."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "mmit_compliance_posture",
        "description": "Return organization-scoped open findings counts by severity and POA&M summary.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "mmit_list_rfp_matrices",
        "description": "List organization-scoped shredded RFP opportunities and compliance matrix requirement counts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "description": "Optional search filter on opportunity name or solicitation number."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "mmit_list_proposals",
        "description": "List organization-scoped proposal content library entries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "description": "Optional search filter on title or kind."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "mmit_list_pricing_sheets",
        "description": "List organization-scoped proposal pricing and BOE models.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "description": "Optional search filter on model name or contract type."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "mmit_list_mcp_records",
        "description": "List organization-scoped normalized opportunity records pulled from outbound MCP servers or offline imports.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {"type": "string", "description": "Optional search filter on title, agency, or summary."},
                "naics": {"type": "string", "description": "Optional NAICS code prefix filter."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "additionalProperties": False,
        },
    },
]
INBOUND_TOOL_NAMES = tuple(t["name"] for t in INBOUND_TOOLS)

COLS_MCP_SERVERS = [
    ("id", "Server ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("name", "Server name"),
    ("endpoint_url", "MCP endpoint URL"),
    ("auth_type", "Auth type (none, bearer, header)"),
    ("auth_header", "Custom auth header"),
    ("auth_configured", "Secret configured", "bool"),
    ("enabled", "Enabled (opt-in)", "bool"),
    ("default_tool", "Default MCP tool"),
    ("last_sync_at", "Last sync timestamp"),
    ("last_status", "Last sync status"),
    ("created_at", "Created timestamp"),
    ("updated_at", "Updated timestamp"),
]
KEEP_MCP_SERVERS = {c[0] for c in COLS_MCP_SERVERS}

COLS_MCP_MANIFEST = [
    ("name", "Server name"),
    ("version", "Server version"),
    ("protocol_version", "MCP protocol version"),
    ("transport", "MCP transport"),
    ("auth", "Authentication mechanism"),
    ("read_only", "Read-only mode", "bool"),
    ("tools", "Available read-only tool descriptors"),
]


class McpServerCreateIn(BaseModel):
    org_id: Optional[int] = Field(default=None, description="Target organization ID (defaults to token primary org).")
    name: str = Field(..., min_length=1, max_length=120, description="Display name for the outbound MCP server.")
    endpoint_url: str = Field(..., min_length=8, max_length=512, description="Public HTTP(S) Streamable-HTTP MCP URL.")
    auth_type: str = Field(default="none", description="Authentication mode: none, bearer, or header.")
    auth_header: str = Field(default="", max_length=64, description="Header name when auth_type is header.")
    secret: str = Field(default="", max_length=1024, description="Optional token/API key (encrypted at rest, never returned).")
    enabled: bool = Field(default=False, description="Opt-in enablement (default false for offline-first safety).")
    default_tool: str = Field(default="", max_length=128, description="Optional default tool name for pulls.")
    field_map_json: str = Field(default="{}", max_length=4096, description="Optional JSON field mapping overrides.")


SCHEMA = """
CREATE TABLE IF NOT EXISTS mcp_outbound_servers(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    auth_type TEXT NOT NULL DEFAULT 'none',
    auth_header TEXT NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 0,
    default_tool TEXT NOT NULL DEFAULT '',
    field_map_json TEXT NOT NULL DEFAULT '{}',
    discovered_tools_json TEXT NOT NULL DEFAULT '[]',
    last_sync_at TEXT NOT NULL DEFAULT '',
    last_status TEXT NOT NULL DEFAULT '',
    idem_key TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mcp_out_org ON mcp_outbound_servers(org_id, enabled);

CREATE TABLE IF NOT EXISTS mcp_pull_runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    server_id INTEGER NOT NULL DEFAULT 0,
    tool_name TEXT NOT NULL DEFAULT '',
    args_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'ok',
    record_count INTEGER NOT NULL DEFAULT 0,
    error_msg TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mcp_runs_org ON mcp_pull_runs(org_id, id);

CREATE TABLE IF NOT EXISTS mcp_pull_records(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    server_id INTEGER NOT NULL DEFAULT 0,
    run_id INTEGER NOT NULL DEFAULT 0,
    external_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    agency TEXT NOT NULL DEFAULT '',
    naics TEXT NOT NULL DEFAULT '',
    opportunity_type TEXT NOT NULL DEFAULT '',
    due_date TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mcp_rec_org ON mcp_pull_records(org_id, id);
CREATE INDEX IF NOT EXISTS idx_mcp_rec_ext ON mcp_pull_records(org_id, external_id);

CREATE TABLE IF NOT EXISTS mcp_inbound_config(
    org_id INTEGER PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0,
    read_only INTEGER NOT NULL DEFAULT 1,
    allowed_tools_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS mcp_inbound_tokens(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    label TEXT NOT NULL DEFAULT '',
    token_prefix TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL DEFAULT 'read',
    revoked INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL DEFAULT '',
    last_used_at TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mcp_tok_org ON mcp_inbound_tokens(org_id, revoked);

CREATE TABLE IF NOT EXISTS mcp_audit_log(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    direction TEXT NOT NULL DEFAULT 'outbound',
    actor TEXT NOT NULL DEFAULT '',
    tool_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_org ON mcp_audit_log(org_id, id);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def init_db(c: Optional[sqlite3.Connection] = None) -> None:
    if c is not None:
        c.executescript(SCHEMA)
        return
    with _db.conn() as conn:
        conn.executescript(SCHEMA)


def migrate() -> None:
    init_db()
    for tbl in (
        "mcp_outbound_servers",
        "mcp_pull_runs",
        "mcp_pull_records",
        "mcp_inbound_config",
        "mcp_inbound_tokens",
        "mcp_audit_log",
    ):
        if tbl not in ten.ORG_TABLES:
            ten.ORG_TABLES.append(tbl)


# ------------------------------------------------------------------ Helpers: RBAC, org, crypto, CSV

def _active_org_id(u: dict[str, Any]) -> int:
    if u.get("is_platform_admin") or u.get("platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        allowed = sorted({int(r["id"]) for r in rows} or {1})
    else:
        allowed = sorted(
            {int(o) for o in (ten.admin_orgs(u) or ())}
            | {int(o) for o in (ten.view_orgs(u) or ())}
        )
    if not allowed:
        raise HTTPException(403, "No organization scope available")
    return allowed[0]


def _can_read(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin") or u.get("platform_admin"):
        return True
    groups = {g.strip() for g in str(u.get("groups") or "").split(",") if g.strip()}
    if groups & set(READ_ROLES):
        return True
    return bool((ten.admin_orgs(u) or ()) or (ten.view_orgs(u) or ()))


def _can_manage(u: dict[str, Any]) -> bool:
    if u.get("is_platform_admin"):
        return True
    groups = {g.strip() for g in str(u.get("groups") or "").split(",") if g.strip()}
    if groups & set(MANAGE_ROLES):
        return True
    return _active_org_id(u) in ten.admin_orgs(u)


def _require_read(u: dict[str, Any]) -> None:
    if not _can_read(u):
        raise HTTPException(403, "Insufficient permissions to view MCP Hub")


def _require_manage(u: dict[str, Any]) -> None:
    if not _can_manage(u):
        raise HTTPException(403, "Insufficient permissions to manage MCP Hub")


def _encrypt_secret(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    return keyvault.encrypt_bytes(val.encode("utf-8"))


def _decrypt_secret(enc: str) -> str:
    val = (enc or "").strip()
    if not val:
        return ""
    return keyvault.decrypt_bytes(val).decode("utf-8")


def _csv_cell(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _log_mcp_audit(
    c: sqlite3.Connection,
    org_id: int,
    direction: str,
    actor: str,
    tool_name: str,
    status: str,
    detail: str = "",
) -> None:
    c.execute(
        """INSERT INTO mcp_audit_log(org_id, direction, actor, tool_name, status, detail, created_at)
           VALUES(?, ?, ?, ?, ?, ?, ?)""",
        (
            int(org_id),
            direction[:16],
            (actor or "system")[:120],
            (tool_name or "")[:128],
            (status or "ok")[:32],
            (detail or "")[:500],
            _now_iso(),
        ),
    )


# ------------------------------------------------------------------ SSRF Guard

_FORBIDDEN_V4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network((0x64400000, 10)),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)
_FORBIDDEN_V6_NETS = (
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _FORBIDDEN_V4_NETS)
    return any(ip_obj in net for net in _FORBIDDEN_V6_NETS)


def validate_outbound_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate an outbound MCP endpoint URL against SSRF rules.

    Requires http:// or https://, blocks localhost/internal hostnames, blocks all
    loopback, private, link-local, multicast, reserved, and unspecified IPs, and
    optionally resolves DNS to verify every returned address is public.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Endpoint URL is required")
    if len(cleaned) > 512:
        raise ValueError("Endpoint URL exceeds maximum length")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Endpoint URL must use http:// or https://")
    if parsed.username or parsed.password:
        raise ValueError("Endpoint URL must not embed credentials")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Endpoint URL is missing a hostname")
    if (
        host in FORBIDDEN_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        raise ValueError(f"Forbidden internal hostname: {host}")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port < 1 or port > 65535:
        raise ValueError("Invalid port number")

    # Direct IP literal check
    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise ValueError(f"Forbidden non-public IP address: {host}")
        return cleaned

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"Unable to resolve hostname '{host}': {exc}") from exc
        if not infos:
            raise ValueError(f"No DNS records found for hostname '{host}'")
        for info in infos:
            addr_str = info[4][0]
            try:
                resolved_ip = ipaddress.ip_address(addr_str)
            except ValueError as exc:
                raise ValueError(f"Invalid resolved address '{addr_str}'") from exc
            if _is_forbidden_ip(resolved_ip):
                raise ValueError(f"Hostname '{host}' resolves to forbidden non-public IP {addr_str}")

    return cleaned


# ------------------------------------------------------------------ Outbound Streamable-HTTP MCP Client

def _http_post_mcp(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float = OUTBOUND_TIMEOUT_SEC,
) -> tuple[int, str, bytes]:
    """Perform a bounded, redirect-disabled Streamable-HTTP POST to an MCP endpoint."""
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream("POST", url, json=payload, headers=headers) as resp:
            ctype = (resp.headers.get("content-type") or "application/json").lower()
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > MAX_MCP_BYTES:
                    raise ValueError(f"MCP response exceeded {MAX_MCP_BYTES} byte cap")
                chunks.append(chunk)
            return resp.status_code, ctype, b"".join(chunks)


def parse_streamable_http_response(
    content_type: str,
    body: bytes,
    request_id: Any = None,
) -> dict[str, Any]:
    """Parse either application/json or text/event-stream MCP JSON-RPC 2.0 responses."""
    text = body.decode("utf-8", errors="replace").strip()
    if not text:
        raise ValueError("Empty response from MCP server")

    ctype = (content_type or "").lower()
    if "text/event-stream" in ctype or text.startswith("event:") or text.startswith("data:"):
        messages: list[dict[str, Any]] = []
        data_lines: list[str] = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if line.startswith("data:"):
                data_lines.append(line[5:].strip())
            elif not line and data_lines:
                blob = "\n".join(data_lines).strip()
                data_lines = []
                if blob and blob != "[DONE]":
                    try:
                        parsed = json.loads(blob)
                        if isinstance(parsed, dict):
                            messages.append(parsed)
                    except json.JSONDecodeError:
                        continue
        if data_lines:
            blob = "\n".join(data_lines).strip()
            if blob and blob != "[DONE]":
                try:
                    parsed = json.loads(blob)
                    if isinstance(parsed, dict):
                        messages.append(parsed)
                except json.JSONDecodeError:
                    pass
        if not messages:
            raise ValueError("No valid JSON-RPC payloads found in SSE stream")
        if request_id is not None:
            for msg in messages:
                if msg.get("id") == request_id and ("result" in msg or "error" in msg):
                    return msg
        for msg in reversed(messages):
            if "result" in msg or "error" in msg:
                return msg
        return messages[-1]

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON from MCP server: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("MCP JSON-RPC response must be a JSON object")
    return parsed


def _build_outbound_headers(server_row: dict[str, Any]) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    auth_type = str(server_row.get("auth_type") or "none").lower()
    secret_enc = str(server_row.get("secret_enc") or "")
    if auth_type != "none" and secret_enc:
        secret = _decrypt_secret(secret_enc)
        if auth_type == "bearer":
            headers["Authorization"] = f"Bearer {secret}"
        elif auth_type == "header":
            hname = str(server_row.get("auth_header") or "").strip()
            if hname and HEADER_NAME_RE.match(hname):
                headers[hname] = secret
    return headers


def mcp_outbound_rpc(
    server_row: dict[str, Any],
    method: str,
    params: Optional[dict[str, Any]] = None,
    req_id: int = 1,
) -> dict[str, Any]:
    """Send one SSRF-validated JSON-RPC 2.0 call to an outbound MCP server."""
    url = validate_outbound_url(str(server_row["endpoint_url"]), resolve_dns=True)
    headers = _build_outbound_headers(server_row)
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params if params is not None else {},
    }
    status_code, ctype, raw_body = _http_post_mcp(url, payload, headers, timeout=OUTBOUND_TIMEOUT_SEC)
    if status_code < 200 or status_code >= 300:
        raise ValueError(f"MCP server returned HTTP {status_code}")
    rpc_resp = parse_streamable_http_response(ctype, raw_body, request_id=req_id)
    if "error" in rpc_resp and rpc_resp["error"]:
        err = rpc_resp["error"]
        msg = err.get("message") if isinstance(err, dict) else str(err)
        raise ValueError(f"MCP JSON-RPC error: {msg}")
    result = rpc_resp.get("result")
    return result if isinstance(result, dict) else {"value": result}


def discover_outbound_tools(
    c: sqlite3.Connection,
    org_id: int,
    server_id: int,
    actor: str = "operator",
) -> list[dict[str, Any]]:
    row = c.execute(
        "SELECT * FROM mcp_outbound_servers WHERE id=? AND org_id=?",
        (int(server_id), int(org_id)),
    ).fetchone()
    if not row:
        raise ValueError("Outbound MCP server not found")
    srv = dict(row)
    if not int(srv.get("enabled") or 0):
        raise ValueError("Outbound MCP server is disabled (opt-in required)")

    ts = _now_iso()
    try:
        # Optional initialize handshake (best-effort)
        try:
            mcp_outbound_rpc(
                srv,
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mmit-mcp-client", "version": _meta.APP_VERSION},
                },
                req_id=1,
            )
        except Exception:
            pass

        res = mcp_outbound_rpc(srv, "tools/list", {}, req_id=2)
        raw_tools = res.get("tools") if isinstance(res.get("tools"), list) else []
        tools: list[dict[str, Any]] = []
        for t in raw_tools[:100]:
            if isinstance(t, dict) and t.get("name"):
                tools.append({
                    "name": str(t["name"])[:128],
                    "description": str(t.get("description") or "")[:300],
                    "inputSchema": t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {},
                })
        c.execute(
            """UPDATE mcp_outbound_servers
               SET discovered_tools_json=?, last_sync_at=?, last_status=?, updated_at=?
               WHERE id=? AND org_id=?""",
            (json.dumps(tools), ts, f"discovered:{len(tools)}", ts, int(server_id), int(org_id)),
        )
        _log_mcp_audit(c, org_id, "outbound", actor, "tools/list", "ok", f"server={srv['name']} tools={len(tools)}")
        return tools
    except Exception as exc:
        c.execute(
            "UPDATE mcp_outbound_servers SET last_status=?, updated_at=? WHERE id=? AND org_id=?",
            (f"error:{str(exc)[:180]}", ts, int(server_id), int(org_id)),
        )
        _log_mcp_audit(c, org_id, "outbound", actor, "tools/list", "error", f"server={srv['name']} {str(exc)[:200]}")
        raise


# ------------------------------------------------------------------ Normalization & Ingestion

def _extract_raw_items(payload: Any) -> list[dict[str, Any]]:
    """Extract a list of opportunity dicts from MCP tools/call or raw JSON payloads."""
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if not isinstance(payload, dict):
        return []

    # Unwrap JSON-RPC envelope if present
    if "result" in payload and isinstance(payload["result"], (dict, list)):
        return _extract_raw_items(payload["result"])

    # MCP structuredContent
    sc = payload.get("structuredContent")
    if sc is not None:
        items = _extract_raw_items(sc)
        if items:
            return items

    # Known list containers
    for key in ("opportunitiesData", "opportunities", "items", "results", "records", "data"):
        val = payload.get(key)
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]

    # MCP content array: [{"type": "text", "text": "<json>"}]
    content = payload.get("content")
    if isinstance(content, list):
        collected: list[dict[str, Any]] = []
        for entry in content:
            if isinstance(entry, dict) and entry.get("type") == "text" and isinstance(entry.get("text"), str):
                txt = entry["text"].strip()
                if txt.startswith("{") or txt.startswith("["):
                    try:
                        parsed = json.loads(txt)
                        collected.extend(_extract_raw_items(parsed))
                    except json.JSONDecodeError:
                        continue
        if collected:
            return collected

    # Single opportunity object fallback
    if any(k in payload for k in ("title", "solicitationName", "noticeId", "name")):
        return [payload]
    return []


def _parse_field_map(field_map_json: str) -> dict[str, list[str]]:
    merged = {k: list(v) for k, v in DEFAULT_FIELD_MAP.items()}
    raw = (field_map_json or "").strip()
    if not raw or raw == "{}":
        return merged
    try:
        custom = json.loads(raw)
    except json.JSONDecodeError:
        return merged
    if not isinstance(custom, dict):
        return merged
    for target, src in custom.items():
        if target not in merged:
            continue
        if isinstance(src, str) and src.strip():
            merged[target] = [src.strip()] + [x for x in merged[target] if x != src.strip()]
        elif isinstance(src, list):
            cleaned = [str(x).strip() for x in src if str(x).strip()]
            if cleaned:
                merged[target] = cleaned + [x for x in merged[target] if x not in cleaned]
    return merged


def normalize_record(item: dict[str, Any], field_map: dict[str, list[str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for target, keys in field_map.items():
        val = ""
        for k in keys:
            if k in item and item[k] not in (None, ""):
                v = item[k]
                if isinstance(v, (dict, list)):
                    val = json.dumps(v)
                else:
                    val = str(v).strip()
                break
        out[target] = val
    if not out["title"]:
        out["title"] = out["external_id"] or "Untitled Opportunity"
    return out


def _sync_to_opportunity_radar_if_present(
    c: sqlite3.Connection,
    org_id: int,
    norm: dict[str, str],
) -> None:
    """Bridge normalized MCP pull records into Opportunity Radar when its table is present."""
    try:
        exists = c.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='opp_radar_items'"
        ).fetchone()
        if not exists:
            return
        from . import opportunity_radar as _opprad
        _opprad.ingest_opportunity_batch(
            c,
            int(org_id),
            [{
                "external_id": norm.get("external_id") or "",
                "source_kind": "mcp",
                "jurisdiction": "federal",
                "notice_type": norm.get("opportunity_type") or "rfp",
                "title": norm.get("title") or "Untitled Opportunity",
                "agency": norm.get("agency") or "",
                "naics": norm.get("naics") or "",
                "due_date": norm.get("due_date") or "",
                "source_url": norm.get("url") or "",
                "summary": norm.get("summary") or "",
            }],
            actor="mcp-hub",
        )
    except Exception:
        return


def ingest_mcp_items(
    c: sqlite3.Connection,
    org_id: int,
    items: list[dict[str, Any]],
    *,
    server_id: int = 0,
    run_id: int = 0,
    field_map_json: str = "{}",
) -> int:
    fmap = _parse_field_map(field_map_json)
    ts = _now_iso()
    saved = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        norm = normalize_record(item, fmap)
        ext_id = norm["external_id"][:160]
        raw_str = json.dumps(item)[:8192]
        if ext_id:
            existing = c.execute(
                "SELECT id FROM mcp_pull_records WHERE org_id=? AND external_id=?",
                (int(org_id), ext_id),
            ).fetchone()
            if existing:
                c.execute(
                    """UPDATE mcp_pull_records
                       SET server_id=?, run_id=?, title=?, agency=?, naics=?, opportunity_type=?,
                           due_date=?, url=?, summary=?, raw_json=?
                       WHERE id=? AND org_id=?""",
                    (
                        int(server_id),
                        int(run_id),
                        norm["title"][:300],
                        norm["agency"][:200],
                        norm["naics"][:32],
                        norm["opportunity_type"][:80],
                        norm["due_date"][:64],
                        norm["url"][:512],
                        norm["summary"][:2000],
                        raw_str,
                        int(existing["id"]),
                        int(org_id),
                    ),
                )
                _sync_to_opportunity_radar_if_present(c, org_id, norm)
                saved += 1
                continue
        c.execute(
            """INSERT INTO mcp_pull_records(
                   org_id, server_id, run_id, external_id, title, agency, naics,
                   opportunity_type, due_date, url, summary, raw_json, created_at
               ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                int(org_id),
                int(server_id),
                int(run_id),
                ext_id,
                norm["title"][:300],
                norm["agency"][:200],
                norm["naics"][:32],
                norm["opportunity_type"][:80],
                norm["due_date"][:64],
                norm["url"][:512],
                norm["summary"][:2000],
                raw_str,
                ts,
            ),
        )
        _sync_to_opportunity_radar_if_present(c, org_id, norm)
        saved += 1
    return saved


def pull_outbound_server(
    c: sqlite3.Connection,
    org_id: int,
    server_id: int,
    *,
    tool_name: str = "",
    args_json: str = "{}",
    actor: str = "operator",
) -> dict[str, Any]:
    row = c.execute(
        "SELECT * FROM mcp_outbound_servers WHERE id=? AND org_id=?",
        (int(server_id), int(org_id)),
    ).fetchone()
    if not row:
        raise ValueError("Outbound MCP server not found")
    srv = dict(row)
    if not int(srv.get("enabled") or 0):
        raise ValueError("Outbound MCP server is disabled (opt-in required)")

    tname = (tool_name or srv.get("default_tool") or "").strip()
    if not tname or not TOOL_NAME_RE.match(tname):
        raise ValueError("Valid MCP tool name is required")

    try:
        args_obj = json.loads(args_json or "{}")
    except json.JSONDecodeError as exc:
        raise ValueError(f"Tool arguments must be valid JSON: {exc}") from exc
    if not isinstance(args_obj, dict):
        raise ValueError("Tool arguments must be a JSON object")

    ts = _now_iso()
    try:
        res = mcp_outbound_rpc(
            srv,
            "tools/call",
            {"name": tname, "arguments": args_obj},
            req_id=3,
        )
        items = _extract_raw_items(res)
        cur = c.execute(
            """INSERT INTO mcp_pull_runs(org_id, server_id, tool_name, args_json, status, record_count, error_msg, created_by, created_at)
               VALUES(?, ?, ?, ?, 'ok', 0, '', ?, ?)""",
            (int(org_id), int(server_id), tname, json.dumps(args_obj), actor[:120], ts),
        )
        run_id = int(cur.lastrowid)
        count = ingest_mcp_items(
            c,
            org_id,
            items,
            server_id=int(server_id),
            run_id=run_id,
            field_map_json=str(srv.get("field_map_json") or "{}"),
        )
        c.execute("UPDATE mcp_pull_runs SET record_count=? WHERE id=?", (count, run_id))
        c.execute(
            "UPDATE mcp_outbound_servers SET last_sync_at=?, last_status=?, updated_at=? WHERE id=? AND org_id=?",
            (ts, f"ok:{count}", ts, int(server_id), int(org_id)),
        )
        _log_mcp_audit(c, org_id, "outbound", actor, tname, "ok", f"server={srv['name']} records={count}")
        return {"run_id": run_id, "record_count": count, "status": "ok"}
    except Exception as exc:
        err = str(exc)[:300]
        c.execute(
            """INSERT INTO mcp_pull_runs(org_id, server_id, tool_name, args_json, status, record_count, error_msg, created_by, created_at)
               VALUES(?, ?, ?, ?, 'error', 0, ?, ?, ?)""",
            (int(org_id), int(server_id), tname, json.dumps(args_obj), err, actor[:120], ts),
        )
        c.execute(
            "UPDATE mcp_outbound_servers SET last_status=?, updated_at=? WHERE id=? AND org_id=?",
            (f"error:{err[:160]}", ts, int(server_id), int(org_id)),
        )
        _log_mcp_audit(c, org_id, "outbound", actor, tname, "error", f"server={srv['name']} {err[:200]}")
        raise


# ------------------------------------------------------------------ CRUD: Outbound Servers & Inbound Config/Tokens

def _serialize_server(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    d = dict(row)
    return {
        "id": int(d["id"]),
        "org_id": int(d["org_id"]),
        "name": str(d["name"]),
        "endpoint_url": str(d["endpoint_url"]),
        "auth_type": str(d["auth_type"]),
        "auth_header": str(d.get("auth_header") or ""),
        "auth_configured": bool(d.get("secret_enc")),
        "enabled": bool(d.get("enabled")),
        "default_tool": str(d.get("default_tool") or ""),
        "last_sync_at": str(d.get("last_sync_at") or ""),
        "last_status": str(d.get("last_status") or ""),
        "created_at": str(d.get("created_at") or ""),
        "updated_at": str(d.get("updated_at") or ""),
    }


def create_outbound_server(
    c: sqlite3.Connection,
    org_id: int,
    *,
    name: str,
    endpoint_url: str,
    auth_type: str = "none",
    auth_header: str = "",
    secret: str = "",
    enabled: bool = False,
    default_tool: str = "",
    field_map_json: str = "{}",
    actor: str = "operator",
    idem_key: str = "",
) -> dict[str, Any]:
    if idem_key:
        existing = c.execute(
            "SELECT * FROM mcp_outbound_servers WHERE org_id=? AND idem_key=?",
            (int(org_id), idem_key[:120]),
        ).fetchone()
        if existing:
            return {"server": _serialize_server(existing), "idempotent_replay": True}

    clean_name = (name or "").strip()[:120]
    if not clean_name:
        raise ValueError("Server name is required")

    clean_url = validate_outbound_url(endpoint_url, resolve_dns=False)
    atype = (auth_type or "none").strip().lower()
    if atype not in VALID_AUTH_TYPES:
        raise ValueError(f"auth_type must be one of: {', '.join(VALID_AUTH_TYPES)}")

    aheader = (auth_header or "").strip()
    if atype == "header":
        if not aheader or not HEADER_NAME_RE.match(aheader):
            raise ValueError("Valid auth_header is required when auth_type is 'header'")
    else:
        aheader = ""

    dtool = (default_tool or "").strip()
    if dtool and not TOOL_NAME_RE.match(dtool):
        raise ValueError("Invalid default_tool name")

    fmap_raw = (field_map_json or "{}").strip() or "{}"
    try:
        parsed_fmap = json.loads(fmap_raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"field_map_json must be valid JSON: {exc}") from exc
    if not isinstance(parsed_fmap, dict):
        raise ValueError("field_map_json must be a JSON object")

    sec_enc = _encrypt_secret(secret) if atype != "none" else ""
    ts = _now_iso()
    cur = c.execute(
        """INSERT INTO mcp_outbound_servers(
               org_id, name, endpoint_url, auth_type, auth_header, secret_enc,
               enabled, default_tool, field_map_json, discovered_tools_json,
               last_sync_at, last_status, idem_key, created_at, updated_at
           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '', 'configured', ?, ?, ?)""",
        (
            int(org_id),
            clean_name,
            clean_url,
            atype,
            aheader,
            sec_enc,
            1 if enabled else 0,
            dtool,
            json.dumps(parsed_fmap),
            idem_key[:120],
            ts,
            ts,
        ),
    )
    row = c.execute("SELECT * FROM mcp_outbound_servers WHERE id=?", (int(cur.lastrowid),)).fetchone()
    _log_mcp_audit(c, org_id, "outbound", actor, "server_create", "ok", f"server={clean_name}")
    return {"server": _serialize_server(row), "idempotent_replay": False}


def get_inbound_config(c: sqlite3.Connection, org_id: int) -> dict[str, Any]:
    row = c.execute("SELECT * FROM mcp_inbound_config WHERE org_id=?", (int(org_id),)).fetchone()
    if not row:
        return {
            "org_id": int(org_id),
            "enabled": False,
            "read_only": True,
            "allowed_tools": list(INBOUND_TOOL_NAMES),
            "updated_at": "",
        }
    try:
        tools = json.loads(row["allowed_tools_json"] or "[]")
    except json.JSONDecodeError:
        tools = []
    valid_tools = [t for t in tools if t in INBOUND_TOOL_NAMES] if isinstance(tools, list) and tools else list(INBOUND_TOOL_NAMES)
    return {
        "org_id": int(row["org_id"]),
        "enabled": bool(row["enabled"]),
        "read_only": bool(row["read_only"]),
        "allowed_tools": valid_tools,
        "updated_at": str(row["updated_at"] or ""),
    }


def save_inbound_config(
    c: sqlite3.Connection,
    org_id: int,
    *,
    enabled: bool,
    allowed_tools: Optional[list[str]] = None,
    actor: str = "operator",
) -> dict[str, Any]:
    tools = [t for t in (allowed_tools or list(INBOUND_TOOL_NAMES)) if t in INBOUND_TOOL_NAMES]
    if not tools:
        tools = list(INBOUND_TOOL_NAMES)
    ts = _now_iso()
    c.execute(
        """INSERT INTO mcp_inbound_config(org_id, enabled, read_only, allowed_tools_json, updated_at)
           VALUES(?, ?, 1, ?, ?)
           ON CONFLICT(org_id) DO UPDATE SET enabled=excluded.enabled, read_only=1,
             allowed_tools_json=excluded.allowed_tools_json, updated_at=excluded.updated_at""",
        (int(org_id), 1 if enabled else 0, json.dumps(tools), ts),
    )
    _log_mcp_audit(c, org_id, "inbound", actor, "inbound_config", "ok", f"enabled={enabled} tools={len(tools)}")
    return get_inbound_config(c, org_id)


def create_inbound_token(
    c: sqlite3.Connection,
    org_id: int,
    *,
    label: str,
    expires_days: int = 90,
    actor: str = "operator",
) -> dict[str, Any]:
    clean_label = (label or "MCP Client Token").strip()[:120]
    days = max(1, min(365, int(expires_days or 90)))
    plaintext = f"mmit_mcp_{secrets.token_urlsafe(32)}"
    prefix = plaintext[:16]
    thash = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()
    now_dt = datetime.now(timezone.utc)
    ts = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    exp = (now_dt + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = c.execute(
        """INSERT INTO mcp_inbound_tokens(
               org_id, label, token_prefix, token_hash, scopes, revoked,
               expires_at, last_used_at, created_by, created_at
           ) VALUES(?, ?, ?, ?, 'read', 0, ?, '', ?, ?)""",
        (int(org_id), clean_label, prefix, thash, exp, actor[:120], ts),
    )
    _log_mcp_audit(c, org_id, "inbound", actor, "token_create", "ok", f"label={clean_label} prefix={prefix}")
    return {
        "id": int(cur.lastrowid),
        "label": clean_label,
        "token_prefix": prefix,
        "plaintext_token": plaintext,
        "expires_at": exp,
    }


def _authenticate_inbound_token(c: sqlite3.Connection, request: Request) -> tuple[dict[str, Any], dict[str, Any]]:
    auth = (request.headers.get("Authorization") or "").strip()
    if not auth.lower().startswith("bearer "):
        raise HTTPException(401, "Missing Bearer token")
    raw_token = auth[7:].strip()
    if not raw_token:
        raise HTTPException(401, "Empty Bearer token")
    thash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    row = c.execute(
        "SELECT * FROM mcp_inbound_tokens WHERE token_hash=? AND revoked=0",
        (thash,),
    ).fetchone()
    if not row:
        raise HTTPException(401, "Invalid or revoked MCP token")
    tok = dict(row)
    exp = str(tok.get("expires_at") or "").strip()
    if exp and exp < _now_iso():
        raise HTTPException(401, "Expired MCP token")
    cfg = get_inbound_config(c, int(tok["org_id"]))
    if not cfg["enabled"]:
        raise HTTPException(403, "Inbound MMIT MCP endpoint is disabled for this organization")
    c.execute("UPDATE mcp_inbound_tokens SET last_used_at=? WHERE id=?", (_now_iso(), int(tok["id"])))
    return tok, cfg


# ------------------------------------------------------------------ Inbound Read-Only MCP Tools

def _safe_query(c: sqlite3.Connection, sql: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    try:
        return [dict(r) for r in c.execute(sql, params).fetchall()]
    except sqlite3.OperationalError:
        return []


def _clamp_limit(val: Any, default: int = 50) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return default
    return max(1, min(200, n))


def _exec_inbound_tool(
    c: sqlite3.Connection,
    org_id: int,
    tool_name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    oid = int(org_id)
    q_str = str(arguments.get("q") or "").strip().lower()
    like = f"%{q_str}%"
    lim = _clamp_limit(arguments.get("limit"), 50)

    if tool_name == "mmit_list_assets":
        if q_str:
            rows = _safe_query(
                c,
                """SELECT id, name, type, vendor, model, os_version, ip, site, status
                   FROM assets
                   WHERE COALESCE(org_id, 1)=?
                     AND (LOWER(COALESCE(name,'')) LIKE ? OR LOWER(COALESCE(ip,'')) LIKE ?
                          OR LOWER(COALESCE(vendor,'')) LIKE ? OR LOWER(COALESCE(os_version,'')) LIKE ?)
                   ORDER BY id DESC LIMIT ?""",
                (oid, like, like, like, like, lim),
            )
        else:
            rows = _safe_query(
                c,
                """SELECT id, name, type, vendor, model, os_version, ip, site, status
                   FROM assets WHERE COALESCE(org_id, 1)=? ORDER BY id DESC LIMIT ?""",
                (oid, lim),
            )
        return {"org_id": oid, "count": len(rows), "assets": rows}

    if tool_name == "mmit_compliance_posture":
        sev_rows = _safe_query(
            c,
            """SELECT COALESCE(f.severity, 'Unknown') AS severity, COUNT(*) AS cnt
               FROM findings f
               JOIN assets a ON a.id = f.asset_id
               WHERE COALESCE(a.org_id, 1)=? AND LOWER(COALESCE(f.status, 'open')) IN ('open', 'reopened', 'active')
               GROUP BY COALESCE(f.severity, 'Unknown')""",
            (oid,),
        )
        by_sev = {str(r["severity"]): int(r["cnt"]) for r in sev_rows}
        poam_rows = _safe_query(
            c,
            """SELECT COUNT(*) AS cnt FROM poam_items
               WHERE COALESCE(org_id, 1)=? AND LOWER(COALESCE(status, 'open')) NOT IN ('closed', 'completed', 'resolved')""",
            (oid,),
        )
        open_poams = int(poam_rows[0]["cnt"]) if poam_rows else 0
        return {
            "org_id": oid,
            "open_findings_total": sum(by_sev.values()),
            "open_findings_by_severity": by_sev,
            "open_poam_items": open_poams,
        }

    if tool_name == "mmit_list_rfp_matrices":
        if q_str:
            rows = _safe_query(
                c,
                """SELECT o.id, o.number, o.name, o.customer_name, o.solicitation_no, o.stage, o.due_ts,
                          (SELECT COUNT(*) FROM bd_requirements r WHERE r.opp_id = o.id) AS requirement_count
                   FROM bd_opps o
                   WHERE COALESCE(o.org_id, 1)=?
                     AND (LOWER(COALESCE(o.name,'')) LIKE ? OR LOWER(COALESCE(o.solicitation_no,'')) LIKE ?)
                   ORDER BY o.id DESC LIMIT ?""",
                (oid, like, like, lim),
            )
        else:
            rows = _safe_query(
                c,
                """SELECT o.id, o.number, o.name, o.customer_name, o.solicitation_no, o.stage, o.due_ts,
                          (SELECT COUNT(*) FROM bd_requirements r WHERE r.opp_id = o.id) AS requirement_count
                   FROM bd_opps o
                   WHERE COALESCE(o.org_id, 1)=?
                   ORDER BY o.id DESC LIMIT ?""",
                (oid, lim),
            )
        return {"org_id": oid, "count": len(rows), "matrices": rows}

    if tool_name == "mmit_list_proposals":
        if q_str:
            rows = _safe_query(
                c,
                """SELECT id, kind, title, status, owner, version, updated_ts
                   FROM lib_items
                   WHERE COALESCE(org_id, 1)=?
                     AND (LOWER(COALESCE(title,'')) LIKE ? OR LOWER(COALESCE(kind,'')) LIKE ?)
                   ORDER BY id DESC LIMIT ?""",
                (oid, like, like, lim),
            )
        else:
            rows = _safe_query(
                c,
                """SELECT id, kind, title, status, owner, version, updated_ts
                   FROM lib_items
                   WHERE COALESCE(org_id, 1)=?
                   ORDER BY id DESC LIMIT ?""",
                (oid, lim),
            )
        return {"org_id": oid, "count": len(rows), "proposals": rows}

    if tool_name == "mmit_list_pricing_sheets":
        if q_str:
            rows = _safe_query(
                c,
                """SELECT id, opp_id, name, contract_type, status, version, updated_ts
                   FROM price_models
                   WHERE COALESCE(org_id, 1)=?
                     AND (LOWER(COALESCE(name,'')) LIKE ? OR LOWER(COALESCE(contract_type,'')) LIKE ?)
                   ORDER BY id DESC LIMIT ?""",
                (oid, like, like, lim),
            )
        else:
            rows = _safe_query(
                c,
                """SELECT id, opp_id, name, contract_type, status, version, updated_ts
                   FROM price_models
                   WHERE COALESCE(org_id, 1)=?
                   ORDER BY id DESC LIMIT ?""",
                (oid, lim),
            )
        return {"org_id": oid, "count": len(rows), "pricing_sheets": rows}

    if tool_name == "mmit_list_mcp_records":
        naics_filter = str(arguments.get("naics") or "").strip()
        naics_like = f"{naics_filter}%"
        rows = _safe_query(
            c,
            """SELECT id, server_id, external_id, title, agency, naics, opportunity_type, due_date, url, summary, created_at
               FROM mcp_pull_records
               WHERE org_id=?
                 AND (? = '' OR LOWER(title) LIKE ? OR LOWER(agency) LIKE ? OR LOWER(summary) LIKE ?)
                 AND (? = '' OR naics LIKE ?)
               ORDER BY id DESC LIMIT ?""",
            (oid, q_str, like, like, like, naics_filter, naics_like, lim),
        )
        return {"org_id": oid, "count": len(rows), "records": rows}

    raise ValueError(f"Unknown tool: {tool_name}")


# ------------------------------------------------------------------ UI Routes

@router.get("/integrations/mcp", response_class=HTMLResponse)
def ui_mcp_hub(request: Request, q: str = "", naics: str = ""):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_read(u)
    oid = _active_org_id(u)
    msg = request.query_params.get("msg", "")
    err = request.query_params.get("err", "")
    new_token = request.session.pop("mcp_new_token", None) if hasattr(request, "session") else None

    with _db.conn() as c:
        servers_raw = [
            dict(r)
            for r in c.execute(
                "SELECT * FROM mcp_outbound_servers WHERE org_id=? ORDER BY id DESC",
                (oid,),
            ).fetchall()
        ]
        servers = []
        for r in servers_raw:
            s = _serialize_server(r)
            try:
                s["discovered_tools"] = json.loads(r.get("discovered_tools_json") or "[]")
            except json.JSONDecodeError:
                s["discovered_tools"] = []
            servers.append(s)

        q_clean = (q or "").strip()
        q_like = f"%{q_clean.lower()}%"
        naics_clean = (naics or "").strip()
        naics_like = f"{naics_clean}%"
        records = [
            dict(r)
            for r in c.execute(
                """SELECT * FROM mcp_pull_records
                   WHERE org_id=?
                     AND (? = '' OR LOWER(title) LIKE ? OR LOWER(agency) LIKE ? OR LOWER(summary) LIKE ?)
                     AND (? = '' OR naics LIKE ?)
                   ORDER BY id DESC LIMIT 100""",
                (oid, q_clean, q_like, q_like, q_like, naics_clean, naics_like),
            ).fetchall()
        ]
        runs = [
            dict(r)
            for r in c.execute(
                "SELECT * FROM mcp_pull_runs WHERE org_id=? ORDER BY id DESC LIMIT 20",
                (oid,),
            ).fetchall()
        ]
        inbound_cfg = get_inbound_config(c, oid)
        tokens = [
            dict(r)
            for r in c.execute(
                """SELECT id, label, token_prefix, scopes, revoked, expires_at, last_used_at, created_by, created_at
                   FROM mcp_inbound_tokens WHERE org_id=? ORDER BY id DESC""",
                (oid,),
            ).fetchall()
        ]
        audits = [
            dict(r)
            for r in c.execute(
                "SELECT * FROM mcp_audit_log WHERE org_id=? ORDER BY id DESC LIMIT 25",
                (oid,),
            ).fetchall()
        ]

    summary = {
        "outbound_total": len(servers),
        "outbound_enabled": sum(1 for s in servers if s["enabled"]),
        "records_total": len(records),
        "inbound_enabled": inbound_cfg["enabled"],
        "active_tokens": sum(1 for t in tokens if not t["revoked"]),
    }

    return render(
        request,
        "mcp_hub.html",
        u,
        summary=summary,
        servers=servers,
        records=records,
        runs=runs,
        inbound_cfg=inbound_cfg,
        inbound_tools=INBOUND_TOOLS,
        tokens=tokens,
        audits=audits,
        new_token=new_token,
        can_manage=_can_manage(u),
        filter_q=q_clean,
        filter_naics=naics_clean,
        msg=msg,
        err=err,
    )


@router.post("/integrations/mcp/servers")
def ui_create_server(
    request: Request,
    name: str = Form(""),
    endpoint_url: str = Form(""),
    auth_type: str = Form("none"),
    auth_header: str = Form(""),
    secret: str = Form(""),
    enabled: str = Form(""),
    default_tool: str = Form(""),
    field_map_json: str = Form("{}"),
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    try:
        with _db.conn() as c:
            create_outbound_server(
                c,
                oid,
                name=name,
                endpoint_url=endpoint_url,
                auth_type=auth_type,
                auth_header=auth_header,
                secret=secret,
                enabled=str(enabled).lower() in ("1", "true", "on", "yes"),
                default_tool=default_tool,
                field_map_json=field_map_json,
                actor=actor,
            )
        audit(u, f"mcp.server.create org={oid} name={name.strip()[:80]}")
        return go("/integrations/mcp", "Outbound MCP server saved")
    except ValueError as exc:
        return RedirectResponse(f"/integrations/mcp?err={str(exc)[:180]}", status_code=303)


@router.post("/integrations/mcp/servers/{sid}/toggle")
def ui_toggle_server(request: Request, sid: int):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    with _db.conn() as c:
        row = c.execute(
            "SELECT id, name, enabled FROM mcp_outbound_servers WHERE id=? AND org_id=?",
            (int(sid), oid),
        ).fetchone()
        if not row:
            raise HTTPException(404, "MCP server not found")
        new_val = 0 if int(row["enabled"]) else 1
        c.execute(
            "UPDATE mcp_outbound_servers SET enabled=?, updated_at=? WHERE id=? AND org_id=?",
            (new_val, _now_iso(), int(sid), oid),
        )
        _log_mcp_audit(c, oid, "outbound", actor, "server_toggle", "ok", f"server={row['name']} enabled={bool(new_val)}")
    return go("/integrations/mcp", "Server status updated")


@router.post("/integrations/mcp/servers/{sid}/delete")
def ui_delete_server(request: Request, sid: int):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    with _db.conn() as c:
        row = c.execute(
            "SELECT id, name FROM mcp_outbound_servers WHERE id=? AND org_id=?",
            (int(sid), oid),
        ).fetchone()
        if not row:
            raise HTTPException(404, "MCP server not found")
        c.execute("DELETE FROM mcp_outbound_servers WHERE id=? AND org_id=?", (int(sid), oid))
        _log_mcp_audit(c, oid, "outbound", actor, "server_delete", "ok", f"server={row['name']}")
    return go("/integrations/mcp", "Outbound MCP server removed")


@router.post("/integrations/mcp/servers/{sid}/discover")
def ui_discover_server(request: Request, sid: int):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    try:
        with _db.conn() as c:
            tools = discover_outbound_tools(c, oid, sid, actor=actor)
        return go("/integrations/mcp", f"Discovered {len(tools)} MCP tool(s)")
    except ValueError as exc:
        return RedirectResponse(f"/integrations/mcp?err={str(exc)[:180]}", status_code=303)


@router.post("/integrations/mcp/servers/{sid}/pull")
def ui_pull_server(
    request: Request,
    sid: int,
    tool_name: str = Form(""),
    args_json: str = Form("{}"),
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    try:
        with _db.conn() as c:
            res = pull_outbound_server(c, oid, sid, tool_name=tool_name, args_json=args_json, actor=actor)
        return go("/integrations/mcp", f"Pulled {res['record_count']} record(s)")
    except ValueError as exc:
        return RedirectResponse(f"/integrations/mcp?err={str(exc)[:180]}", status_code=303)


@router.post("/integrations/mcp/import")
async def ui_import_json(request: Request, json_file: UploadFile = File(...)):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await json_file.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_MCP_BYTES:
            raise HTTPException(413, f"JSON upload exceeds {MAX_MCP_BYTES // (1024 * 1024)} MiB limit")
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, f"Invalid JSON file: {exc}")

    items = _extract_raw_items(parsed)
    ts = _now_iso()
    with _db.conn() as c:
        cur = c.execute(
            """INSERT INTO mcp_pull_runs(org_id, server_id, tool_name, args_json, status, record_count, error_msg, created_by, created_at)
               VALUES(?, 0, 'offline_import', '{}', 'ok', 0, '', ?, ?)""",
            (oid, actor[:120], ts),
        )
        run_id = int(cur.lastrowid)
        count = ingest_mcp_items(c, oid, items, server_id=0, run_id=run_id)
        c.execute("UPDATE mcp_pull_runs SET record_count=? WHERE id=?", (count, run_id))
        _log_mcp_audit(c, oid, "outbound", actor, "offline_import", "ok", f"records={count}")
    return go("/integrations/mcp", f"Imported {count} record(s) offline")


@router.post("/integrations/mcp/inbound/config")
async def ui_inbound_config(request: Request):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    form = await request.form()
    enabled = str(form.get("enabled") or "").lower() in ("1", "true", "on", "yes")
    allowed = [str(v) for v in form.getlist("allowed_tools") if str(v) in INBOUND_TOOL_NAMES]
    with _db.conn() as c:
        save_inbound_config(c, oid, enabled=enabled, allowed_tools=allowed or list(INBOUND_TOOL_NAMES), actor=actor)
    audit(u, f"mcp.inbound.config org={oid} enabled={enabled}")
    return go("/integrations/mcp", "Inbound MMIT MCP settings updated")


@router.post("/integrations/mcp/inbound/tokens")
def ui_create_inbound_token(
    request: Request,
    label: str = Form("MCP Client Token"),
    expires_days: str = Form("90"),
):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    try:
        days = int(expires_days or "90")
    except ValueError:
        days = 90
    with _db.conn() as c:
        tok = create_inbound_token(c, oid, label=label, expires_days=days, actor=actor)
    if hasattr(request, "session"):
        request.session["mcp_new_token"] = tok["plaintext_token"]
    audit(u, f"mcp.token.create org={oid} prefix={tok['token_prefix']}")
    return go("/integrations/mcp", "Inbound MCP token created (copy now; shown once)")


@router.post("/integrations/mcp/inbound/tokens/{tid}/revoke")
def ui_revoke_inbound_token(request: Request, tid: int):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_manage(u)
    oid = _active_org_id(u)
    actor = str(u.get("username") or "operator")
    with _db.conn() as c:
        row = c.execute(
            "SELECT id, token_prefix FROM mcp_inbound_tokens WHERE id=? AND org_id=?",
            (int(tid), oid),
        ).fetchone()
        if not row:
            raise HTTPException(404, "MCP token not found")
        c.execute("UPDATE mcp_inbound_tokens SET revoked=1 WHERE id=? AND org_id=?", (int(tid), oid))
        _log_mcp_audit(c, oid, "inbound", actor, "token_revoke", "ok", f"prefix={row['token_prefix']}")
    return go("/integrations/mcp", "Inbound MCP token revoked")


@router.get("/integrations/mcp/export.{fmt}")
def ui_export_records(request: Request, fmt: str):
    u = user(request)
    if not u:
        return RedirectResponse("/login", status_code=303)
    _require_read(u)
    oid = _active_org_id(u)
    fmt_clean = (fmt or "").strip().lower()
    if fmt_clean not in ("csv", "json"):
        raise HTTPException(400, "Export format must be csv or json")

    with _db.conn() as c:
        rows = [
            dict(r)
            for r in c.execute(
                """SELECT id, server_id, external_id, title, agency, naics, opportunity_type,
                          due_date, url, summary, created_at
                   FROM mcp_pull_records WHERE org_id=? ORDER BY id DESC LIMIT 5000""",
                (oid,),
            ).fetchall()
        ]

    if fmt_clean == "json":
        return JSONResponse(
            {"org_id": oid, "count": len(rows), "records": rows},
            headers={"Content-Disposition": 'attachment; filename="mcp-pull-records.json"'},
        )

    buf = io.StringIO()
    cols = ["id", "server_id", "external_id", "title", "agency", "naics", "opportunity_type", "due_date", "url", "summary", "created_at"]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for r in rows:
        writer.writerow([_csv_cell(r.get(col, "")) for col in cols])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mcp-pull-records.csv"'},
    )


# ------------------------------------------------------------------ Integrator API v1

@router.get("/api/v1/integrations/mcp")
def api_list_mcp_servers(request: Request, org_id: Optional[int] = None):
    tok = apiq.authenticate(request, "alerts:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if org_id is not None:
        if int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        org_ids = [int(org_id)]
    else:
        org_ids = sorted(allowed)

    rows: list[dict[str, Any]] = []
    agg = {
        "outbound_total": 0,
        "outbound_enabled": 0,
        "records_total": 0,
        "inbound_enabled_orgs": 0,
        "active_tokens": 0,
    }
    with _db.conn() as c:
        for oid in org_ids:
            srvs = [
                _serialize_server(r)
                for r in c.execute(
                    "SELECT * FROM mcp_outbound_servers WHERE org_id=? ORDER BY id DESC",
                    (oid,),
                ).fetchall()
            ]
            rows.extend(srvs)
            agg["outbound_total"] += len(srvs)
            agg["outbound_enabled"] += sum(1 for s in srvs if s["enabled"])
            rec_cnt = c.execute("SELECT COUNT(*) AS n FROM mcp_pull_records WHERE org_id=?", (oid,)).fetchone()
            agg["records_total"] += int(rec_cnt["n"]) if rec_cnt else 0
            cfg = get_inbound_config(c, oid)
            if cfg["enabled"]:
                agg["inbound_enabled_orgs"] += 1
            tok_cnt = c.execute(
                "SELECT COUNT(*) AS n FROM mcp_inbound_tokens WHERE org_id=? AND revoked=0",
                (oid,),
            ).fetchone()
            agg["active_tokens"] += int(tok_cnt["n"]) if tok_cnt else 0

    resp = apiq.listing_py(request, tok, "mcp_servers", rows, COLS_MCP_SERVERS, KEEP_MCP_SERVERS)
    payload = json.loads(resp.body)
    payload["summary"] = agg
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)


@router.post("/api/v1/integrations/mcp/servers")
def api_create_mcp_server(request: Request, body: McpServerCreateIn):
    tok = apiq.authenticate(request, "alerts:write")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    if body.org_id is not None:
        if int(body.org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization outside token scope")
        target_org = int(body.org_id)
    else:
        target_org = min(allowed)

    idem_key = (request.headers.get("Idempotency-Key") or "").strip()[:120]
    actor = str(tok.get("name") or tok.get("user") or f"token:{tok.get('id', 'api')}")

    try:
        with _db.conn() as c:
            res = create_outbound_server(
                c,
                target_org,
                name=body.name,
                endpoint_url=body.endpoint_url,
                auth_type=body.auth_type,
                auth_header=body.auth_header,
                secret=body.secret,
                enabled=body.enabled,
                default_tool=body.default_tool,
                field_map_json=body.field_map_json,
                actor=actor,
                idem_key=idem_key,
            )
    except ValueError as exc:
        raise ApiError(422, "invalid_input", str(exc))

    replayed = bool(res.get("idempotent_replay"))
    apiq.log_read(tok, "integrations/mcp/servers", 1)
    hdrs: dict[str, str] = {}
    if replayed:
        hdrs["Idempotent-Replayed"] = "true"
    return JSONResponse(res, status_code=200 if replayed else 201, headers=hdrs)


# ------------------------------------------------------------------ Inbound MMIT MCP Server Endpoint

@router.get("/api/v1/mcp")
def api_mcp_manifest():
    """Public capability manifest for the optional MMIT MCP server (no sensitive data)."""
    return {
        "name": "mmit-mcp",
        "version": _meta.APP_VERSION,
        "protocol_version": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "auth": "bearer",
        "read_only": True,
        "tools": [{"name": t["name"], "description": t["description"]} for t in INBOUND_TOOLS],
    }


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": result})


def _jsonrpc_err(req_id: Any, code: int, message: str, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}},
        status_code=status_code,
    )


@router.post("/api/v1/mcp")
async def api_mcp_rpc(request: Request):
    """Token-scoped, read-only-by-default MMIT MCP JSON-RPC 2.0 endpoint."""
    from .. import security as _sec
    raw = await _sec.read_body_limited(request, max_bytes=MAX_INBOUND_BODY_BYTES)

    with _db.conn() as c:
        tok, cfg = _authenticate_inbound_token(c, request)
        org_id = int(tok["org_id"])
        actor = f"mcp:{tok['token_prefix']}"

        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            _log_mcp_audit(c, org_id, "inbound", actor, "parse", "error", "invalid json")
            return _jsonrpc_err(None, -32700, "Parse error", status_code=400)

        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
            _log_mcp_audit(c, org_id, "inbound", actor, "invalid_request", "error", "bad jsonrpc envelope")
            return _jsonrpc_err(body.get("id") if isinstance(body, dict) else None, -32600, "Invalid Request", status_code=400)

        req_id = body.get("id")
        method = body["method"]
        params = body.get("params") if isinstance(body.get("params"), dict) else {}

        if method == "initialize":
            _log_mcp_audit(c, org_id, "inbound", actor, "initialize", "ok", "")
            return _jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "mmit-mcp", "version": _meta.APP_VERSION},
                    "capabilities": {"tools": {}},
                },
            )

        if method == "ping":
            _log_mcp_audit(c, org_id, "inbound", actor, "ping", "ok", "")
            return _jsonrpc_ok(req_id, {})

        if method == "tools/list":
            allowed_set = set(cfg["allowed_tools"])
            tools = [t for t in INBOUND_TOOLS if t["name"] in allowed_set]
            _log_mcp_audit(c, org_id, "inbound", actor, "tools/list", "ok", f"count={len(tools)}")
            return _jsonrpc_ok(req_id, {"tools": tools})

        if method == "tools/call":
            tname = str(params.get("name") or "").strip()
            targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            if tname not in cfg["allowed_tools"]:
                _log_mcp_audit(c, org_id, "inbound", actor, tname or "unknown", "denied", "tool not allowlisted")
                return _jsonrpc_err(req_id, -32602, f"Tool not allowed or unknown: {tname}")
            try:
                data = _exec_inbound_tool(c, org_id, tname, targs)
            except Exception as exc:
                _log_mcp_audit(c, org_id, "inbound", actor, tname, "error", str(exc)[:200])
                return _jsonrpc_err(req_id, -32603, f"Tool execution error: {exc}")
            _log_mcp_audit(c, org_id, "inbound", actor, tname, "ok", f"org={org_id}")
            return _jsonrpc_ok(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(data)}],
                    "structuredContent": data,
                },
            )

        _log_mcp_audit(c, org_id, "inbound", actor, method, "error", "method not found")
        return _jsonrpc_err(req_id, -32601, f"Method not found: {method}")


migrate()


def audit_mcp_tool_governance() -> dict:
    """NIST AI RMF, OWASP LLM Top 10 & Zero-Trust MCP Server / Tool Integration Governance Auditor."""
    from datetime import datetime, timezone
    from ..db import q as _q

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    try:
        servers = _q("SELECT id, name, endpoint_url, auth_type, enabled, last_status FROM mcp_outbound_servers")
    except Exception:
        servers = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append({"severity": severity, "control": control, "code": code, "resource": resource, "detail": detail, "remediation": remediation})

    enabled_cnt = 0
    for sv in servers:
        if not int(sv.get("enabled") or 0):
            continue
        enabled_cnt += 1
        sid = sv.get("id")
        sname = str(sv.get("name") or f"mcp-{sid}")
        url = str(sv.get("endpoint_url") or "").strip().lower()
        atype = str(sv.get("auth_type") or "none").strip().lower()
        lst = str(sv.get("last_status") or "").strip().lower()
        if url.startswith("http://") and not (url.startswith("http://127.0.0.1") or url.startswith("http://localhost")):
            _add("critical", "NIST SC-8 / OWASP LLM07", "MCP_PLAINTEXT_HTTP_ENDPOINT", f"mcp_server:{sid}:{sname}",
                 f"Enabled MCP server '{sname}' uses unencrypted plaintext HTTP transport ({sv.get('endpoint_url')}).",
                 "Migrate the MCP server endpoint to HTTPS / mTLS before exchanging tool payloads.")
        if atype in ("", "none"):
            _add("critical", "NIST IA-3 / Zero-Trust MCP", "MCP_UNAUTHENTICATED_SERVER", f"mcp_server:{sid}:{sname}",
                 f"Enabled MCP server '{sname}' is configured with auth_type='none'.",
                 "Require bearer token, API key, or OAuth/mTLS authentication for every enabled MCP integration.")
        if lst in ("error", "failed", "timeout"):
            _add("medium", "NIST AI RMF / SI-4", "MCP_SERVER_SYNC_ERROR", f"mcp_server:{sid}:{sname}",
                 f"Enabled MCP server '{sname}' last sync status is '{lst}'.",
                 "Inspect MCP pull run logs, verify credentials/TLS, or disable stale MCP integrations.")

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    return {
        "audited_at": now_iso,
        "frameworks": ["NIST AI RMF 1.0", "OWASP Top 10 for LLM & Agentic Applications", "NIST SP 800-53 SC-8 / IA-3"],
        "summary": {"score": score, "grade": grade, "servers_configured": len(servers), "servers_enabled": enabled_cnt, "findings_total": len(findings), "severity_counts": sev_counts},
        "findings": findings,
    }


def _mcp_tool_governance_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Enterprise MCP Server & AI Tool Integration Governance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** configured={s['servers_configured']}, enabled={s['servers_enabled']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "", "| Severity | Control | Code | Resource | Detail |", "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | NIST AI RMF / SC-8 | CLEAN | mcp_hub | All enabled MCP servers enforce HTTPS transport and authenticated access |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/mcp-tool-governance-audit")
def api_mcp_tool_governance_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require
    from . import apiq
    if (request.headers.get("authorization") or "").lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        require(user(request), "Admin", "ISSO", "Auditor", "Server", "Network")
    report = audit_mcp_tool_governance()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_mcp_tool_governance_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
