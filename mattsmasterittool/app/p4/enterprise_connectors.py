"""Enterprise connectors: CrowdStrike Falcon read-only inventory, opt-in Ansible runner, and AWS/Azure/GCP live inventory hooks.

All connectors and runners are strictly disabled by default and make zero outbound network calls
or subprocess invocations unless explicitly configured and enabled per organization (and for the
Ansible runner, additionally enabled via MMIT_ANSIBLE_ENABLED=1).

Secrets are encrypted at rest via app.keyvault (FIPS-aware keyring) and never returned in API
responses, HTML templates, or audit logs."""
from __future__ import annotations

import importlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import keyvault
from ..db import conn, ex, now, q
from ..main import audit, render, user
from . import tenancy as ten

log = logging.getLogger("mmit.enterprise_connectors")
router = APIRouter()

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS falcon_connectors(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 0,
  base_url TEXT NOT NULL DEFAULT 'https://api.crowdstrike.com',
  client_id TEXT NOT NULL DEFAULT '',
  secret_enc TEXT NOT NULL DEFAULT '',
  sync_spotlight INTEGER NOT NULL DEFAULT 0,
  last_sync_at TEXT,
  last_status TEXT DEFAULT 'disabled',
  last_message TEXT DEFAULT '',
  updated_by TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS falcon_hosts(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  device_id TEXT NOT NULL,
  asset_id INTEGER,
  hostname TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '',
  sensor_version TEXT NOT NULL DEFAULT '',
  local_ip TEXT NOT NULL DEFAULT '',
  external_ip TEXT NOT NULL DEFAULT '',
  containment_status TEXT NOT NULL DEFAULT 'normal',
  tags_json TEXT NOT NULL DEFAULT '[]',
  spotlight_vulns INTEGER NOT NULL DEFAULT 0,
  last_seen TEXT DEFAULT '',
  synced_at TEXT NOT NULL,
  UNIQUE(org_id, device_id)
);
CREATE INDEX IF NOT EXISTS ix_falcon_hosts_org ON falcon_hosts(org_id, hostname);

CREATE TABLE IF NOT EXISTS ansible_runner_configs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 0,
  playbook_root TEXT NOT NULL DEFAULT '',
  default_timeout_sec INTEGER NOT NULL DEFAULT 120,
  max_output_bytes INTEGER NOT NULL DEFAULT 65536,
  updated_by TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS ansible_runner_runs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  queue_job_id INTEGER,
  playbook TEXT NOT NULL,
  status TEXT NOT NULL,
  rc INTEGER,
  target_count INTEGER NOT NULL DEFAULT 0,
  check_mode INTEGER NOT NULL DEFAULT 1,
  extra_vars_masked TEXT NOT NULL DEFAULT '{}',
  output_summary TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ansible_runs_org ON ansible_runner_runs(org_id, id DESC);

CREATE TABLE IF NOT EXISTS cloud_inv_connectors(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  provider TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0,
  auth_mode TEXT NOT NULL DEFAULT 'iam_role',
  account_or_project TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  partition TEXT NOT NULL DEFAULT 'commercial',
  secret_enc TEXT NOT NULL DEFAULT '',
  last_sync_at TEXT,
  last_status TEXT DEFAULT 'disabled',
  last_message TEXT DEFAULT '',
  updated_by TEXT,
  updated_at TEXT,
  UNIQUE(org_id, provider)
);
CREATE TABLE IF NOT EXISTS cloud_inv_resources(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  provider TEXT NOT NULL,
  account_or_project TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '{}',
  synced_at TEXT NOT NULL,
  UNIQUE(org_id, provider, account_or_project, resource_type, resource_id)
);
CREATE INDEX IF NOT EXISTS ix_cloud_inv_org ON cloud_inv_resources(org_id, provider, resource_type);
"""

# ---------------------------------------------------------------------------
# Constants & API column schemas
# ---------------------------------------------------------------------------
FALCON_ALLOWED_BASE_URLS = frozenset({
    "https://api.crowdstrike.com",
    "https://api.us-2.crowdstrike.com",
    "https://api.eu-1.crowdstrike.com",
    "https://api.laggar.gcw.crowdstrike.com",
})

CLOUD_PROVIDERS = ("aws", "azure", "gcp")
CLOUD_AUTH_MODES = ("iam_role", "credential_ref", "service_principal", "workload_identity")
CLOUD_PARTITIONS = ("commercial", "gov")

DEFAULT_PLAYBOOK_ROOT = str(Path(__file__).resolve().parents[2] / "ansible" / "playbooks")
_SHELL_META_RE = re.compile(r"[;&|$\x60()<>\r\n\x00\\]")
_TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")
_SECRET_KEY_MARKERS = (
    "pass", "secret", "token", "key", "cred", "auth", "bearer", "private", "cookie",
)

COLS_FALCON_HOSTS = [
    ("id", "Host record ID", "int"),
    ("org_id", "Customer", "int"),
    ("device_id", "CrowdStrike Falcon agent/device ID"),
    ("asset_id", "Linked MMIT asset ID", "int"),
    ("hostname", "Endpoint hostname"),
    ("platform", "Operating system platform"),
    ("os_version", "OS version"),
    ("sensor_version", "Falcon sensor version"),
    ("local_ip", "Local IP address"),
    ("external_ip", "External IP address"),
    ("containment_status", "Host containment status"),
    ("spotlight_vulns", "Open Spotlight vulnerability count", "int"),
    ("last_seen", "Last seen timestamp"),
    ("synced_at", "Last sync timestamp"),
]

COLS_ANSIBLE_RUNS = [
    ("id", "Run ID", "int"),
    ("org_id", "Customer", "int"),
    ("queue_job_id", "Linked automation queue job ID", "int"),
    ("playbook", "Relative playbook path"),
    ("status", "Run status"),
    ("rc", "Process return code", "int"),
    ("target_count", "Number of validated targets", "int"),
    ("check_mode", "Whether dry-run check mode was enforced", "int"),
    ("actor", "User or service triggering the run"),
    ("started_at", "Start timestamp"),
    ("finished_at", "Completion timestamp"),
]

COLS_CLOUD_RESOURCES = [
    ("id", "Resource record ID", "int"),
    ("org_id", "Customer", "int"),
    ("provider", "Cloud provider (aws, azure, gcp)"),
    ("account_or_project", "Account, subscription, or project identifier"),
    ("region", "Cloud region or location"),
    ("resource_type", "Normalized resource type"),
    ("resource_id", "Provider resource identifier"),
    ("name", "Resource display name"),
    ("state", "Observed resource state"),
    ("synced_at", "Last sync timestamp"),
]

# ---------------------------------------------------------------------------
# Encryption & redaction helpers
# ---------------------------------------------------------------------------
def _enc_secret(raw: str) -> str:
    return keyvault.encrypt_bytes(raw.encode("utf-8")) if raw else ""


def _dec_secret(tok: str | None) -> str:
    if not tok:
        return ""
    try:
        return keyvault.decrypt_bytes(tok).decode("utf-8")
    except Exception:
        log.warning("Failed to decrypt stored connector secret")
        return ""


def _is_secret_key(key: str) -> bool:
    low = str(key or "").lower()
    return any(m in low for m in _SECRET_KEY_MARKERS)


def mask_extra_vars(data: Any) -> tuple[Any, list[str]]:
    """Recursively redact sensitive keys and collect secret string values for output scrubbing."""
    secrets_found: list[str] = []

    def _walk(obj: Any) -> Any:
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if _is_secret_key(str(k)):
                    if isinstance(v, str) and len(v) >= 4:
                        secrets_found.append(v)
                    out[str(k)] = "***REDACTED***"
                else:
                    out[str(k)] = _walk(v)
            return out
        if isinstance(obj, list):
            return [_walk(x) for x in obj]
        return obj

    return _walk(data), secrets_found


def scrub_text(text: str, secret_values: list[str], max_bytes: int = 65536) -> str:
    out = text or ""
    for sv in secret_values:
        if sv and len(sv) >= 4:
            out = out.replace(sv, "***REDACTED***")
    enc = out.encode("utf-8", errors="replace")
    if len(enc) > max_bytes:
        out = enc[:max_bytes].decode("utf-8", errors="replace") + "\n...[truncated]"
    return out


# ---------------------------------------------------------------------------
# SSRF & allowlist validation
# ---------------------------------------------------------------------------
def _reject_private_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    check_ip = ip_obj.ipv4_mapped if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped else ip_obj
    if (
        check_ip.is_private
        or check_ip.is_loopback
        or check_ip.is_link_local
        or check_ip.is_multicast
        or check_ip.is_reserved
        or check_ip.is_unspecified
    ):
        raise ValueError(f"Blocked non-public IP target: {check_ip}")


def validate_falcon_base_url(url: str, *, resolve_dns: bool = False) -> str:
    """Validate CrowdStrike Falcon base URL against strict HTTPS cloud allowlist and SSRF guard."""
    raw = (url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("CrowdStrike Falcon base URL is required")
    parsed = urlparse(raw)
    if parsed.scheme != "https":
        raise ValueError("CrowdStrike Falcon base URL must use HTTPS")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ValueError("CrowdStrike Falcon base URL must be a bare cloud API origin")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("CrowdStrike Falcon base URL is missing a hostname")
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        _reject_private_ip(ip_obj)
        raise ValueError("CrowdStrike Falcon base URL must use an allowlisted CrowdStrike domain, not a raw IP")
    normalized = f"https://{host}" + (f":{parsed.port}" if parsed.port and parsed.port != 443 else "")
    if normalized not in FALCON_ALLOWED_BASE_URLS:
        raise ValueError(
            "CrowdStrike Falcon base URL is not in the allowed CrowdStrike cloud list "
            f"({', '.join(sorted(FALCON_ALLOWED_BASE_URLS))})"
        )
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Could not resolve {host}: {exc}") from exc
        for info in infos:
            _reject_private_ip(ipaddress.ip_address(info[4][0]))
    return normalized


# ---------------------------------------------------------------------------
# Component 1: CrowdStrike Falcon Read-Only Inventory Connector
# ---------------------------------------------------------------------------
def get_falcon_config(org_id: int) -> dict[str, Any]:
    row = q("SELECT * FROM falcon_connectors WHERE org_id=?", (int(org_id),), one=True)
    if not row:
        return {
            "org_id": int(org_id),
            "enabled": 0,
            "base_url": "https://api.crowdstrike.com",
            "client_id": "",
            "secret_set": False,
            "sync_spotlight": 0,
            "last_sync_at": "",
            "last_status": "disabled",
            "last_message": "",
        }
    return {
        "id": row["id"],
        "org_id": row["org_id"],
        "enabled": int(row["enabled"]),
        "base_url": row["base_url"],
        "client_id": row["client_id"],
        "secret_set": bool(row["secret_enc"]),
        "sync_spotlight": int(row["sync_spotlight"]),
        "last_sync_at": row["last_sync_at"] or "",
        "last_status": row["last_status"] or "disabled",
        "last_message": row["last_message"] or "",
    }


def save_falcon_config(
    org_id: int,
    *,
    enabled: bool,
    base_url: str,
    client_id: str,
    client_secret: str = "",
    sync_spotlight: bool = False,
    actor: str = "system",
) -> dict[str, Any]:
    clean_url = validate_falcon_base_url(base_url)
    cid = (client_id or "").strip()[:128]
    existing = q("SELECT secret_enc FROM falcon_connectors WHERE org_id=?", (int(org_id),), one=True)
    sec_enc = _enc_secret(client_secret.strip()) if client_secret.strip() else (existing["secret_enc"] if existing else "")
    ts = now()
    status = "configured" if enabled else "disabled"
    with conn() as c:
        c.execute(
            """INSERT INTO falcon_connectors(org_id, enabled, base_url, client_id, secret_enc, sync_spotlight, last_status, updated_by, updated_at)
               VALUES(?,?,?,?,?,?,?,?,?)
               ON CONFLICT(org_id) DO UPDATE SET
                 enabled=excluded.enabled,
                 base_url=excluded.base_url,
                 client_id=excluded.client_id,
                 secret_enc=excluded.secret_enc,
                 sync_spotlight=excluded.sync_spotlight,
                 last_status=excluded.last_status,
                 updated_by=excluded.updated_by,
                 updated_at=excluded.updated_at""",
            (int(org_id), int(bool(enabled)), clean_url, cid, sec_enc, int(bool(sync_spotlight)), status, actor, ts),
        )
    return get_falcon_config(org_id)


def _match_asset_id(org_id: int, hostname: str, local_ip: str) -> int | None:
    if hostname:
        hit = q(
            "SELECT id FROM assets WHERE org_id=? AND LOWER(name)=LOWER(?) LIMIT 1",
            (int(org_id), hostname),
            one=True,
        )
        if hit:
            return int(hit["id"])
    if local_ip:
        hit = q(
            "SELECT id FROM assets WHERE org_id=? AND ip=? LIMIT 1",
            (int(org_id), local_ip),
            one=True,
        )
        if hit:
            return int(hit["id"])
    return None


def sync_falcon_inventory(
    org_id: int,
    *,
    dry_run: bool = False,
    actor: str = "system",
    transport: httpx.BaseTransport | None = None,
    max_pages: int = 20,
) -> dict[str, Any]:
    """Run read-only CrowdStrike Falcon OAuth2 host + optional Spotlight sync for one organization."""
    row = q("SELECT * FROM falcon_connectors WHERE org_id=?", (int(org_id),), one=True)
    if not row or (not int(row["enabled"]) and not dry_run):
        return {
            "ok": False,
            "status": "disabled",
            "message": "CrowdStrike Falcon connector is disabled for this organization.",
            "hosts_discovered": 0,
            "hosts_upserted": 0,
            "spotlight_vulns": 0,
        }
    base_url = validate_falcon_base_url(row["base_url"], resolve_dns=(transport is None))
    client_id = (row["client_id"] or "").strip()
    client_secret = _dec_secret(row["secret_enc"])
    if not client_id or not client_secret:
        return {
            "ok": False,
            "status": "not_configured",
            "message": "CrowdStrike Falcon client ID and client secret are required.",
            "hosts_discovered": 0,
            "hosts_upserted": 0,
            "spotlight_vulns": 0,
        }

    client_kwargs: dict[str, Any] = {"base_url": base_url, "timeout": 20.0, "follow_redirects": False}
    if transport is not None:
        client_kwargs["transport"] = transport

    device_ids: list[str] = []
    hosts: list[dict[str, Any]] = []
    spotlight_by_host: dict[str, int] = {}
    spotlight_total = 0

    with httpx.Client(**client_kwargs) as cl:
        tok_r = cl.post(
            "/oauth2/token",
            data={"client_id": client_id, "client_secret": client_secret},
            headers={"Accept": "application/json"},
        )
        if tok_r.status_code not in (200, 201):
            msg = f"OAuth2 token request failed with HTTP {tok_r.status_code}"
            _record_falcon_status(org_id, "error", msg)
            return {"ok": False, "status": "auth_failed", "message": msg, "hosts_discovered": 0, "hosts_upserted": 0, "spotlight_vulns": 0}
        access_token = (tok_r.json() or {}).get("access_token") or ""
        if not access_token:
            msg = "OAuth2 response did not include an access_token"
            _record_falcon_status(org_id, "error", msg)
            return {"ok": False, "status": "auth_failed", "message": msg, "hosts_discovered": 0, "hosts_upserted": 0, "spotlight_vulns": 0}

        headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/json"}
        offset = None
        for _ in range(max(1, min(int(max_pages), 50))):
            params: dict[str, Any] = {"limit": 100}
            if offset:
                params["offset"] = offset
            scroll_r = cl.get("/devices/queries/devices-scroll/v1", params=params, headers=headers)
            if scroll_r.status_code != 200:
                msg = f"Device scroll failed with HTTP {scroll_r.status_code}"
                _record_falcon_status(org_id, "error", msg)
                return {"ok": False, "status": "error", "message": msg, "hosts_discovered": len(device_ids), "hosts_upserted": 0, "spotlight_vulns": 0}
            payload = scroll_r.json() or {}
            batch_ids = [str(x) for x in (payload.get("resources") or []) if x]
            device_ids.extend(batch_ids)
            next_offset = ((payload.get("meta") or {}).get("pagination") or {}).get("offset")
            if not batch_ids or not next_offset or next_offset == offset:
                break
            offset = next_offset

        for i in range(0, len(device_ids), 100):
            chunk = device_ids[i : i + 100]
            ent_r = cl.post("/devices/entities/devices/v2", json={"ids": chunk}, headers=headers)
            if ent_r.status_code != 200:
                msg = f"Device entity lookup failed with HTTP {ent_r.status_code}"
                _record_falcon_status(org_id, "error", msg)
                return {"ok": False, "status": "error", "message": msg, "hosts_discovered": len(device_ids), "hosts_upserted": 0, "spotlight_vulns": 0}
            for item in (ent_r.json() or {}).get("resources") or []:
                if isinstance(item, dict) and item.get("device_id"):
                    hosts.append(item)

        if int(row["sync_spotlight"]):
            sp_r = cl.get(
                "/spotlight/queries/vulnerabilities/v1",
                params={"filter": "status:'open'", "limit": 400},
                headers=headers,
            )
            if sp_r.status_code == 200:
                sp_res = (sp_r.json() or {}).get("resources") or []
                spotlight_total = len(sp_res)
                for entry in sp_res:
                    if isinstance(entry, dict) and entry.get("aid"):
                        aid = str(entry["aid"])
                        spotlight_by_host[aid] = spotlight_by_host.get(aid, 0) + 1

    ts = now()
    upserted = 0
    if not dry_run:
        with conn() as c:
            for h in hosts:
                did = str(h.get("device_id") or "")[:128]
                hostname = str(h.get("hostname") or "")[:255]
                local_ip = str(h.get("local_ip") or "")[:64]
                external_ip = str(h.get("external_ip") or "")[:64]
                platform = str(h.get("platform_name") or h.get("platform") or "")[:64]
                os_ver = str(h.get("os_version") or "")[:128]
                sensor_ver = str(h.get("agent_version") or "")[:64]
                containment = str(h.get("status") or "normal")[:64]
                tags = h.get("tags") if isinstance(h.get("tags"), list) else []
                last_seen = str(h.get("last_seen") or "")[:64]
                aid = _match_asset_id(org_id, hostname, local_ip)
                v_cnt = spotlight_by_host.get(did, 0)
                c.execute(
                    """INSERT INTO falcon_hosts(
                         org_id, device_id, asset_id, hostname, platform, os_version, sensor_version,
                         local_ip, external_ip, containment_status, tags_json, spotlight_vulns, last_seen, synced_at
                       ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(org_id, device_id) DO UPDATE SET
                         asset_id=excluded.asset_id,
                         hostname=excluded.hostname,
                         platform=excluded.platform,
                         os_version=excluded.os_version,
                         sensor_version=excluded.sensor_version,
                         local_ip=excluded.local_ip,
                         external_ip=excluded.external_ip,
                         containment_status=excluded.containment_status,
                         tags_json=excluded.tags_json,
                         spotlight_vulns=excluded.spotlight_vulns,
                         last_seen=excluded.last_seen,
                         synced_at=excluded.synced_at""",
                    (
                        int(org_id), did, aid, hostname, platform, os_ver, sensor_ver,
                        local_ip, external_ip, containment, json.dumps(tags), v_cnt, last_seen, ts,
                    ),
                )
                upserted += 1

    msg = f"{'Dry-run verified' if dry_run else 'Synced'} {len(hosts)} host(s)"
    if int(row["sync_spotlight"]):
        msg += f", {spotlight_total} open Spotlight item(s)"
    _record_falcon_status(org_id, "ok", msg, synced_at=ts if not dry_run else None)
    return {
        "ok": True,
        "status": "dry_run_ok" if dry_run else "ok",
        "message": msg,
        "hosts_discovered": len(hosts),
        "hosts_upserted": upserted,
        "spotlight_vulns": spotlight_total,
    }


def _record_falcon_status(org_id: int, status: str, message: str, synced_at: str | None = None) -> None:
    if synced_at:
        ex(
            "UPDATE falcon_connectors SET last_sync_at=?, last_status=?, last_message=? WHERE org_id=?",
            (synced_at, status, message[:300], int(org_id)),
        )
    else:
        ex(
            "UPDATE falcon_connectors SET last_status=?, last_message=? WHERE org_id=?",
            (status, message[:300], int(org_id)),
        )


# ---------------------------------------------------------------------------
# Component 2: Opt-In Ansible Runner for the Existing Queue
# ---------------------------------------------------------------------------
def is_ansible_env_enabled() -> bool:
    return os.environ.get("MMIT_ANSIBLE_ENABLED", "").strip() == "1"


def get_ansible_config(org_id: int) -> dict[str, Any]:
    row = q("SELECT * FROM ansible_runner_configs WHERE org_id=?", (int(org_id),), one=True)
    env_on = is_ansible_env_enabled()
    if not row:
        return {
            "org_id": int(org_id),
            "env_enabled": env_on,
            "enabled": 0,
            "playbook_root": DEFAULT_PLAYBOOK_ROOT,
            "default_timeout_sec": 120,
            "max_output_bytes": 65536,
        }
    return {
        "id": row["id"],
        "org_id": row["org_id"],
        "env_enabled": env_on,
        "enabled": int(row["enabled"]),
        "playbook_root": row["playbook_root"] or DEFAULT_PLAYBOOK_ROOT,
        "default_timeout_sec": int(row["default_timeout_sec"]),
        "max_output_bytes": int(row["max_output_bytes"]),
    }


def save_ansible_config(
    org_id: int,
    *,
    enabled: bool,
    playbook_root: str = "",
    default_timeout_sec: int = 120,
    max_output_bytes: int = 65536,
    actor: str = "system",
) -> dict[str, Any]:
    timeout_cap = max(5, min(int(default_timeout_sec), 600))
    output_cap = max(1024, min(int(max_output_bytes), 262144))
    root = playbook_root.strip() or DEFAULT_PLAYBOOK_ROOT
    if _SHELL_META_RE.search(root):
        raise ValueError("Playbook root contains disallowed characters")
    ts = now()
    with conn() as c:
        c.execute(
            """INSERT INTO ansible_runner_configs(org_id, enabled, playbook_root, default_timeout_sec, max_output_bytes, updated_by, updated_at)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(org_id) DO UPDATE SET
                 enabled=excluded.enabled,
                 playbook_root=excluded.playbook_root,
                 default_timeout_sec=excluded.default_timeout_sec,
                 max_output_bytes=excluded.max_output_bytes,
                 updated_by=excluded.updated_by,
                 updated_at=excluded.updated_at""",
            (int(org_id), int(bool(enabled)), root, timeout_cap, output_cap, actor, ts),
        )
    return get_ansible_config(org_id)


def validate_playbook_path(playbook: str, playbook_root: str) -> Path:
    """Resolve and strictly confine a relative playbook path inside the allowlisted root directory."""
    raw = (playbook or "").strip()
    if not raw:
        raise ValueError("Playbook path is required")
    if _SHELL_META_RE.search(raw):
        raise ValueError("Playbook path contains disallowed characters")
    p_rel = Path(raw)
    if p_rel.is_absolute() or ".." in p_rel.parts:
        raise ValueError("Playbook path must be relative and may not traverse directories")
    if p_rel.suffix.lower() not in (".yml", ".yaml"):
        raise ValueError("Playbook must have a .yml or .yaml extension")
    root = Path(playbook_root).resolve()
    candidate = (root / p_rel).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError("Playbook resolves outside the allowlisted playbook directory") from exc
    if not candidate.is_file():
        raise ValueError(f"Playbook not found in allowlisted directory: {raw}")
    return candidate


def validate_targets(org_id: int, targets: list[str] | None = None, asset_ids: list[int] | None = None) -> list[str]:
    clean: list[str] = []
    if asset_ids:
        rows = q(
            "SELECT ip, name FROM assets WHERE org_id=? AND id IN (SELECT value FROM json_each(?))",
            (int(org_id), json.dumps([int(a) for a in asset_ids])),
        )
        for r in rows:
            val = (r["ip"] or r["name"] or "").strip()
            if val:
                clean.append(val)
    for t in targets or []:
        s = str(t or "").strip()
        if not s:
            continue
        if _SHELL_META_RE.search(s) or not _TARGET_RE.match(s):
            raise ValueError(f"Invalid target host/IP: {s}")
        clean.append(s)
    deduped = list(dict.fromkeys(clean))
    if not deduped:
        raise ValueError("At least one valid target host or asset is required")
    if len(deduped) > 500:
        raise ValueError("Target list exceeds maximum of 500 hosts per run")
    return deduped


def run_ansible_playbook(
    org_id: int,
    *,
    playbook: str,
    targets: list[str] | None = None,
    asset_ids: list[int] | None = None,
    check_mode: bool = True,
    extra_vars: dict[str, Any] | None = None,
    timeout_sec: int | None = None,
    queue_job_id: int | None = None,
    actor: str = "system",
    executor=None,
    ansible_bin_path: str | None = None,
) -> dict[str, Any]:
    """Execute an allowlisted Ansible playbook in a temp inventory dir with strict safety controls."""
    cfg = get_ansible_config(org_id)
    if not is_ansible_env_enabled() or not int(cfg["enabled"]):
        raise PermissionError(
            "Ansible runner is disabled (requires MMIT_ANSIBLE_ENABLED=1 and per-organization opt-in)."
        )

    pb_path = validate_playbook_path(playbook, cfg["playbook_root"])
    valid_targets = validate_targets(org_id, targets=targets, asset_ids=asset_ids)

    ev_dict = extra_vars if extra_vars is not None else {}
    if not isinstance(ev_dict, dict):
        raise ValueError("extra_vars must be a JSON object")
    masked_vars, secret_values = mask_extra_vars(ev_dict)
    masked_json = json.dumps(masked_vars, sort_keys=True)

    exe = ansible_bin_path or shutil.which("ansible-playbook")
    if not exe:
        raise RuntimeError("ansible-playbook executable is not installed on this server")

    eff_timeout = max(5, min(int(timeout_sec or cfg["default_timeout_sec"]), 600))
    max_bytes = int(cfg["max_output_bytes"])
    started = now()

    status = "failed"
    rc = -1
    summary = ""

    td_path: str | None = None
    with tempfile.TemporaryDirectory(prefix="mmit_ansible_") as td:
        td_path = td
        inv_file = os.path.join(td, "inventory.ini")
        vars_file = os.path.join(td, "extra_vars.json")
        with open(inv_file, "w", encoding="utf-8") as fh:
            fh.write("[targets]\n")
            for host in valid_targets:
                fh.write(f"{host}\n")
        os.chmod(inv_file, 0o600)
        with open(vars_file, "w", encoding="utf-8") as fh:
            json.dump(ev_dict, fh)
        os.chmod(vars_file, 0o600)

        argv = [exe, "-i", inv_file, str(pb_path), "-e", f"@{vars_file}"]
        if check_mode:
            argv.append("--check")

        safe_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": td,
            "ANSIBLE_HOST_KEY_CHECKING": "True",
            "ANSIBLE_NOCOLOR": "1",
        }

        runner_fn = executor or subprocess.run
        try:
            proc = runner_fn(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=eff_timeout,
                env=safe_env,
            )
            rc = int(getattr(proc, "returncode", -1))
            combined = (getattr(proc, "stdout", "") or "") + ("\n" + getattr(proc, "stderr", "") if getattr(proc, "stderr", "") else "")
            summary = scrub_text(combined.strip(), secret_values, max_bytes=max_bytes)
            status = "succeeded" if rc == 0 else "failed"
        except subprocess.TimeoutExpired:
            rc = 124
            status = "timed_out"
            summary = f"Ansible playbook timed out after {eff_timeout}s"

    finished = now()
    run_id = ex(
        """INSERT INTO ansible_runner_runs(
             org_id, queue_job_id, playbook, status, rc, target_count, check_mode,
             extra_vars_masked, output_summary, actor, started_at, finished_at
           ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            int(org_id),
            int(queue_job_id) if queue_job_id is not None else None,
            playbook.strip(),
            status,
            rc,
            len(valid_targets),
            int(bool(check_mode)),
            masked_json,
            summary,
            actor,
            started,
            finished,
        ),
    )

    if queue_job_id is not None:
        q_status = "Check passed" if (check_mode and rc == 0) else ("Succeeded" if rc == 0 else "Failed")
        ex(
            "UPDATE ansible_jobs SET status=?, check_mode=?, output=?, finished=? WHERE id=?",
            (q_status, int(bool(check_mode)), summary, finished, int(queue_job_id)),
        )

    try:
        from . import auto_evidence
        auto_evidence.emit_operational_evidence(
            org_id=int(org_id),
            event_type="ansible_run",
            source_id=f"ansible-run:{int(run_id)}",
            title=f"Ansible Playbook Run #{int(run_id)}: {playbook.strip()} ({status})",
            summary=f"Playbook={playbook.strip()} targets={len(valid_targets)} check_mode={bool(check_mode)} rc={rc} status={status}",
            actor=str(actor or "system"),
            controls=("CM-3", "SI-2"),
            payload={
                "run_id": int(run_id),
                "queue_job_id": int(queue_job_id) if queue_job_id is not None else None,
                "playbook": playbook.strip(),
                "status": status,
                "rc": rc,
                "target_count": len(valid_targets),
                "check_mode": bool(check_mode),
                "extra_vars_masked": masked_vars,
            },
        )
    except Exception:
        pass
    return {
        "id": run_id,
        "org_id": int(org_id),
        "queue_job_id": queue_job_id,
        "playbook": playbook.strip(),
        "status": status,
        "rc": rc,
        "target_count": len(valid_targets),
        "check_mode": bool(check_mode),
        "extra_vars_masked": masked_vars,
        "output_summary": summary,
        "actor": actor,
        "started_at": started,
        "finished_at": finished,
        "temp_dir_cleaned": bool(td_path and not os.path.exists(td_path)),
    }


# ---------------------------------------------------------------------------
# Component 3: AWS / Azure / GCP Live Inventory Connector Hooks
# ---------------------------------------------------------------------------
class CloudInventoryDriver:
    """Base pluggable driver for optional cloud inventory discovery."""

    provider: str = ""
    sdk_module: str = ""
    install_hint: str = ""

    def sdk_available(self) -> bool:
        try:
            importlib.import_module(self.sdk_module)
            return True
        except ImportError:
            return False

    def discover(self, config: dict[str, Any], secret_blob: str, *, dry_run: bool = False) -> dict[str, Any]:
        if not self.sdk_available():
            return {
                "ok": False,
                "status": "sdk_not_installed",
                "message": f"Optional SDK '{self.sdk_module}' is not installed ({self.install_hint}).",
                "resources": [],
            }
        return self._discover_live(config, secret_blob, dry_run=dry_run)

    def _discover_live(self, config: dict[str, Any], secret_blob: str, *, dry_run: bool = False) -> dict[str, Any]:
        raise NotImplementedError


class AwsInventoryDriver(CloudInventoryDriver):
    provider = "aws"
    sdk_module = "boto3"
    install_hint = "pip install boto3"

    def _discover_live(self, config: dict[str, Any], secret_blob: str, *, dry_run: bool = False) -> dict[str, Any]:
        boto3 = importlib.import_module("boto3")
        creds = json.loads(secret_blob) if secret_blob.strip().startswith("{") else {}
        region = config.get("region") or "us-east-1"
        session = boto3.Session(
            aws_access_key_id=creds.get("access_key_id") or None,
            aws_secret_access_key=creds.get("secret_access_key") or None,
            aws_session_token=creds.get("session_token") or None,
            region_name=region,
        )
        sts = session.client("sts")
        ident = sts.get_caller_identity()
        account = str(ident.get("Account") or config.get("account_or_project") or "")
        if dry_run:
            return {"ok": True, "status": "dry_run_ok", "message": f"Verified AWS identity for account {account}", "resources": []}

        resources: list[dict[str, Any]] = []
        ec2 = session.client("ec2", region_name=region)
        for res in ec2.describe_instances().get("Reservations", []):
            for inst in res.get("Instances", []):
                tags = {t["Key"]: t["Value"] for t in inst.get("Tags", []) if "Key" in t}
                resources.append({
                    "account_or_project": account,
                    "region": region,
                    "resource_type": "aws.ec2.instance",
                    "resource_id": inst.get("InstanceId", ""),
                    "name": tags.get("Name", inst.get("InstanceId", "")),
                    "state": (inst.get("State") or {}).get("Name", "unknown"),
                    "tags": tags,
                })
        rds = session.client("rds", region_name=region)
        for db_i in rds.describe_db_instances().get("DBInstances", []):
            resources.append({
                "account_or_project": account,
                "region": region,
                "resource_type": "aws.rds.instance",
                "resource_id": db_i.get("DBInstanceIdentifier", ""),
                "name": db_i.get("DBInstanceIdentifier", ""),
                "state": db_i.get("DBInstanceStatus", "unknown"),
                "tags": {},
            })
        s3 = session.client("s3")
        for bkt in s3.list_buckets().get("Buckets", []):
            resources.append({
                "account_or_project": account,
                "region": "global",
                "resource_type": "aws.s3.bucket",
                "resource_id": bkt.get("Name", ""),
                "name": bkt.get("Name", ""),
                "state": "active",
                "tags": {},
            })
        iam = session.client("iam")
        for role in iam.list_roles(MaxItems=100).get("Roles", []):
            resources.append({
                "account_or_project": account,
                "region": "global",
                "resource_type": "aws.iam.role",
                "resource_id": role.get("RoleId", role.get("RoleName", "")),
                "name": role.get("RoleName", ""),
                "state": "active",
                "tags": {},
            })
        return {"ok": True, "status": "ok", "message": f"Synced {len(resources)} AWS resource(s)", "resources": resources}


class AzureInventoryDriver(CloudInventoryDriver):
    provider = "azure"
    sdk_module = "azure.mgmt.resource"
    install_hint = "pip install azure-identity azure-mgmt-resource"

    def _discover_live(self, config: dict[str, Any], secret_blob: str, *, dry_run: bool = False) -> dict[str, Any]:
        az_id = importlib.import_module("azure.identity")
        az_res = importlib.import_module("azure.mgmt.resource")
        sub_id = (config.get("account_or_project") or "").strip()
        if not sub_id:
            return {"ok": False, "status": "not_configured", "message": "Azure subscription ID is required.", "resources": []}
        creds = json.loads(secret_blob) if secret_blob.strip().startswith("{") else {}
        if creds.get("client_id") and creds.get("client_secret") and creds.get("tenant_id"):
            cred = az_id.ClientSecretCredential(creds["tenant_id"], creds["client_id"], creds["client_secret"])
        else:
            cred = az_id.DefaultAzureCredential()
        client = az_res.ResourceManagementClient(cred, sub_id)
        if dry_run:
            next(iter(client.resource_groups.list()), None)
            return {"ok": True, "status": "dry_run_ok", "message": f"Verified Azure subscription {sub_id}", "resources": []}

        wanted = {
            "microsoft.compute/virtualmachines": "azure.compute.vm",
            "microsoft.network/virtualnetworks": "azure.network.vnet",
            "microsoft.storage/storageaccounts": "azure.storage.account",
            "microsoft.keyvault/vaults": "azure.keyvault.vault",
        }
        resources: list[dict[str, Any]] = []
        for item in client.resources.list():
            rtype = (getattr(item, "type", "") or "").lower()
            if rtype not in wanted:
                continue
            resources.append({
                "account_or_project": sub_id,
                "region": getattr(item, "location", "") or "",
                "resource_type": wanted[rtype],
                "resource_id": getattr(item, "id", "") or "",
                "name": getattr(item, "name", "") or "",
                "state": getattr(item, "provisioning_state", "active") or "active",
                "tags": dict(getattr(item, "tags", None) or {}),
            })
        return {"ok": True, "status": "ok", "message": f"Synced {len(resources)} Azure resource(s)", "resources": resources}


class GcpInventoryDriver(CloudInventoryDriver):
    provider = "gcp"
    sdk_module = "google.cloud.compute_v1"
    install_hint = "pip install google-cloud-compute google-cloud-storage"

    def _discover_live(self, config: dict[str, Any], secret_blob: str, *, dry_run: bool = False) -> dict[str, Any]:
        compute_v1 = importlib.import_module("google.cloud.compute_v1")
        project = (config.get("account_or_project") or "").strip()
        if not project:
            return {"ok": False, "status": "not_configured", "message": "GCP project ID is required.", "resources": []}
        client = compute_v1.InstancesClient()
        agg = client.aggregated_list(project=project)
        if dry_run:
            return {"ok": True, "status": "dry_run_ok", "message": f"Verified GCP project {project}", "resources": []}
        resources: list[dict[str, Any]] = []
        for zone, resp in agg:
            for inst in getattr(resp, "instances", []) or []:
                resources.append({
                    "account_or_project": project,
                    "region": str(zone).split("/")[-1],
                    "resource_type": "gcp.compute.instance",
                    "resource_id": str(getattr(inst, "id", "")),
                    "name": str(getattr(inst, "name", "")),
                    "state": str(getattr(inst, "status", "unknown")).lower(),
                    "tags": dict(getattr(inst, "labels", None) or {}),
                })
        return {"ok": True, "status": "ok", "message": f"Synced {len(resources)} GCP resource(s)", "resources": resources}


CLOUD_DRIVERS: dict[str, CloudInventoryDriver] = {
    "aws": AwsInventoryDriver(),
    "azure": AzureInventoryDriver(),
    "gcp": GcpInventoryDriver(),
}


def get_cloud_connector(org_id: int, provider: str) -> dict[str, Any]:
    prov = (provider or "").strip().lower()
    if prov not in CLOUD_PROVIDERS:
        raise ValueError(f"Unsupported cloud provider: {provider}")
    row = q("SELECT * FROM cloud_inv_connectors WHERE org_id=? AND provider=?", (int(org_id), prov), one=True)
    if not row:
        return {
            "org_id": int(org_id),
            "provider": prov,
            "label": prov.upper(),
            "enabled": 0,
            "auth_mode": "iam_role" if prov == "aws" else ("service_principal" if prov == "azure" else "workload_identity"),
            "account_or_project": "",
            "region": "",
            "partition": "commercial",
            "secret_set": False,
            "last_sync_at": "",
            "last_status": "disabled",
            "last_message": "",
        }
    return {
        "id": row["id"],
        "org_id": row["org_id"],
        "provider": row["provider"],
        "label": row["label"] or prov.upper(),
        "enabled": int(row["enabled"]),
        "auth_mode": row["auth_mode"],
        "account_or_project": row["account_or_project"],
        "region": row["region"],
        "partition": row["partition"],
        "secret_set": bool(row["secret_enc"]),
        "last_sync_at": row["last_sync_at"] or "",
        "last_status": row["last_status"] or "disabled",
        "last_message": row["last_message"] or "",
    }


def save_cloud_connector(
    org_id: int,
    *,
    provider: str,
    label: str = "",
    enabled: bool = False,
    auth_mode: str = "iam_role",
    account_or_project: str = "",
    region: str = "",
    partition: str = "commercial",
    credentials_secret: str = "",
    actor: str = "system",
) -> dict[str, Any]:
    prov = (provider or "").strip().lower()
    if prov not in CLOUD_PROVIDERS:
        raise ValueError(f"Unsupported cloud provider: {provider}")
    am = (auth_mode or "iam_role").strip().lower()
    if am not in CLOUD_AUTH_MODES:
        raise ValueError(f"Unsupported auth mode: {auth_mode}")
    part = (partition or "commercial").strip().lower()
    if part not in CLOUD_PARTITIONS:
        raise ValueError(f"Unsupported cloud partition: {partition}")
    existing = q("SELECT secret_enc FROM cloud_inv_connectors WHERE org_id=? AND provider=?", (int(org_id), prov), one=True)
    sec_enc = _enc_secret(credentials_secret.strip()) if credentials_secret.strip() else (existing["secret_enc"] if existing else "")
    ts = now()
    status = "configured" if enabled else "disabled"
    with conn() as c:
        c.execute(
            """INSERT INTO cloud_inv_connectors(
                 org_id, provider, label, enabled, auth_mode, account_or_project, region, partition,
                 secret_enc, last_status, updated_by, updated_at
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(org_id, provider) DO UPDATE SET
                 label=excluded.label,
                 enabled=excluded.enabled,
                 auth_mode=excluded.auth_mode,
                 account_or_project=excluded.account_or_project,
                 region=excluded.region,
                 partition=excluded.partition,
                 secret_enc=excluded.secret_enc,
                 last_status=excluded.last_status,
                 updated_by=excluded.updated_by,
                 updated_at=excluded.updated_at""",
            (
                int(org_id), prov, (label or prov.upper()).strip()[:80], int(bool(enabled)),
                am, account_or_project.strip()[:128], region.strip()[:64], part,
                sec_enc, status, actor, ts,
            ),
        )
    return get_cloud_connector(org_id, prov)


def sync_cloud_inventory(
    org_id: int,
    provider: str,
    *,
    dry_run: bool = False,
    actor: str = "system",
    driver: CloudInventoryDriver | None = None,
) -> dict[str, Any]:
    """Run opt-in live inventory discovery for AWS, Azure, or GCP and upsert org-scoped resources."""
    prov = (provider or "").strip().lower()
    if prov not in CLOUD_PROVIDERS:
        raise ValueError(f"Unsupported cloud provider: {provider}")
    row = q("SELECT * FROM cloud_inv_connectors WHERE org_id=? AND provider=?", (int(org_id), prov), one=True)
    if not row or (not int(row["enabled"]) and not dry_run):
        return {
            "ok": False,
            "provider": prov,
            "status": "disabled",
            "message": f"{prov.upper()} live inventory connector is disabled for this organization.",
            "resources_upserted": 0,
        }

    drv = driver or CLOUD_DRIVERS[prov]
    secret_blob = _dec_secret(row["secret_enc"])
    cfg_pub = get_cloud_connector(org_id, prov)
    result = drv.discover(cfg_pub, secret_blob, dry_run=dry_run)
    ts = now()
    upserted = 0

    if result.get("ok") and not dry_run:
        items = result.get("resources") or []
        with conn() as c:
            for item in items:
                if not isinstance(item, dict) or not item.get("resource_id") or not item.get("resource_type"):
                    continue
                acct = str(item.get("account_or_project") or row["account_or_project"] or "")[:128]
                reg = str(item.get("region") or row["region"] or "")[:64]
                rtype = str(item.get("resource_type"))[:96]
                rid = str(item.get("resource_id"))[:255]
                name = str(item.get("name") or rid)[:255]
                state = str(item.get("state") or "unknown")[:64]
                tags = item.get("tags") if isinstance(item.get("tags"), dict) else {}
                c.execute(
                    """INSERT INTO cloud_inv_resources(
                         org_id, provider, account_or_project, region, resource_type, resource_id, name, state, tags_json, synced_at
                       ) VALUES(?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(org_id, provider, account_or_project, resource_type, resource_id) DO UPDATE SET
                         region=excluded.region,
                         name=excluded.name,
                         state=excluded.state,
                         tags_json=excluded.tags_json,
                         synced_at=excluded.synced_at""",
                    (int(org_id), prov, acct, reg, rtype, rid, name, state, json.dumps(tags), ts),
                )
                upserted += 1

    st = str(result.get("status") or ("ok" if result.get("ok") else "error"))
    msg = str(result.get("message") or "")[:300]
    if result.get("ok") and not dry_run:
        ex(
            "UPDATE cloud_inv_connectors SET last_sync_at=?, last_status=?, last_message=? WHERE org_id=? AND provider=?",
            (ts, st, msg, int(org_id), prov),
        )
    else:
        ex(
            "UPDATE cloud_inv_connectors SET last_status=?, last_message=? WHERE org_id=? AND provider=?",
            (st, msg, int(org_id), prov),
        )

    return {
        "ok": bool(result.get("ok")),
        "provider": prov,
        "status": st,
        "message": msg,
        "resources_upserted": upserted,
    }


# ---------------------------------------------------------------------------
# Authorization helpers
# ---------------------------------------------------------------------------
def _authorize_web(u: dict, org_id: int | None) -> int:
    if not u:
        raise HTTPException(401, "Login required")
    if not (u.get("is_platform_admin") or bool(ten.admin_orgs(u))):
        raise HTTPException(403, "Tenant administrator access required")
    allowed = ten.admin_orgs(u)
    if org_id is not None:
        if int(org_id) not in allowed and not u.get("is_platform_admin"):
            raise HTTPException(403, "Cross-tenant access denied")
        return int(org_id)
    if allowed:
        return int(sorted(allowed)[0])
    if u.get("is_platform_admin"):
        row = q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
        return int(row["id"]) if row else 1
    raise HTTPException(403, "No authorized organization found")


def _allowed_orgs_for_token(tok: dict) -> set[int]:
    from . import apiq
    return {int(x) for x in apiq.allowed_orgs(tok)}


# ---------------------------------------------------------------------------
# Web UI routes (/integrations/enterprise)
# ---------------------------------------------------------------------------
@router.get("/integrations/enterprise", response_class=HTMLResponse)
def enterprise_connectors_page(request: Request, org_id: int | None = None, msg: str = "", u=Depends(user)):
    eff_org = _authorize_web(u, org_id)
    falcon = get_falcon_config(eff_org)
    ansible = get_ansible_config(eff_org)
    clouds = {p: get_cloud_connector(eff_org, p) for p in CLOUD_PROVIDERS}

    falcon_hosts = q(
        "SELECT * FROM falcon_hosts WHERE org_id=? ORDER BY synced_at DESC, id DESC LIMIT 100",
        (eff_org,),
    )
    ansible_runs = q(
        "SELECT * FROM ansible_runner_runs WHERE org_id=? ORDER BY id DESC LIMIT 50",
        (eff_org,),
    )
    cloud_resources = q(
        "SELECT * FROM cloud_inv_resources WHERE org_id=? ORDER BY synced_at DESC, id DESC LIMIT 100",
        (eff_org,),
    )
    queued_jobs = q(
        "SELECT id, change_id, playbook, status, ts FROM ansible_jobs ORDER BY id DESC LIMIT 20"
    )
    if u.get("is_platform_admin"):
        orgs = q("SELECT id, name FROM orgs ORDER BY name")
    else:
        a_orgs = [int(x) for x in ten.admin_orgs(u)]
        orgs = q(
            "SELECT id, name FROM orgs WHERE id IN (SELECT value FROM json_each(?)) ORDER BY name",
            (json.dumps(a_orgs),),
        ) if a_orgs else []

    return render(
        request,
        "enterprise_connectors.html",
        u=u,
        org_id=eff_org,
        orgs=orgs,
        msg=msg,
        falcon=falcon,
        falcon_urls=sorted(FALCON_ALLOWED_BASE_URLS),
        falcon_hosts=falcon_hosts,
        ansible=ansible,
        ansible_runs=ansible_runs,
        queued_jobs=queued_jobs,
        clouds=clouds,
        cloud_providers=CLOUD_PROVIDERS,
        cloud_auth_modes=CLOUD_AUTH_MODES,
        cloud_partitions=CLOUD_PARTITIONS,
        cloud_resources=cloud_resources,
    )


@router.post("/integrations/enterprise/falcon/save")
def enterprise_falcon_save(
    org_id: int = Form(...),
    enabled: str = Form(""),
    base_url: str = Form("https://api.crowdstrike.com"),
    client_id: str = Form(""),
    client_secret: str = Form(""),
    sync_spotlight: str = Form(""),
    u=Depends(user),
):
    eff_org = _authorize_web(u, org_id)
    try:
        save_falcon_config(
            eff_org,
            enabled=bool(enabled),
            base_url=base_url,
            client_id=client_id,
            client_secret=client_secret,
            sync_spotlight=bool(sync_spotlight),
            actor=u["username"],
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"Updated CrowdStrike Falcon connector for org {eff_org} (enabled={bool(enabled)})")
    return RedirectResponse(f"/integrations/enterprise?org_id={eff_org}&msg={quote('Saved CrowdStrike Falcon settings')}", status_code=303)


@router.post("/integrations/enterprise/falcon/sync")
def enterprise_falcon_sync(
    org_id: int = Form(...),
    dry_run: str = Form(""),
    u=Depends(user),
):
    eff_org = _authorize_web(u, org_id)
    res = sync_falcon_inventory(eff_org, dry_run=bool(dry_run), actor=u["username"])
    audit(u, f"CrowdStrike Falcon sync for org {eff_org}: {res['status']} ({res['message']})")
    return RedirectResponse(f"/integrations/enterprise?org_id={eff_org}&msg={quote(res['message'])}", status_code=303)


@router.post("/integrations/enterprise/ansible/save")
def enterprise_ansible_save(
    org_id: int = Form(...),
    enabled: str = Form(""),
    playbook_root: str = Form(""),
    default_timeout_sec: int = Form(120),
    max_output_bytes: int = Form(65536),
    u=Depends(user),
):
    eff_org = _authorize_web(u, org_id)
    try:
        save_ansible_config(
            eff_org,
            enabled=bool(enabled),
            playbook_root=playbook_root,
            default_timeout_sec=default_timeout_sec,
            max_output_bytes=max_output_bytes,
            actor=u["username"],
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"Updated Ansible runner config for org {eff_org} (enabled={bool(enabled)})")
    return RedirectResponse(f"/integrations/enterprise?org_id={eff_org}&msg={quote('Saved Ansible runner settings')}", status_code=303)


@router.post("/integrations/enterprise/ansible/run")
def enterprise_ansible_run(
    org_id: int = Form(...),
    playbook: str = Form(...),
    targets: str = Form(""),
    check_mode: str = Form("1"),
    extra_vars_json: str = Form("{}"),
    u=Depends(user),
):
    eff_org = _authorize_web(u, org_id)
    try:
        parsed_vars = json.loads(extra_vars_json or "{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(400, f"Invalid extra_vars JSON: {exc}")
    target_list = [t.strip() for t in re.split(r"[\s,]+", targets or "") if t.strip()]
    try:
        res = run_ansible_playbook(
            eff_org,
            playbook=playbook,
            targets=target_list,
            check_mode=(str(check_mode).lower() not in ("0", "false", "no", "off")),
            extra_vars=parsed_vars,
            actor=u["username"],
        )
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"Ansible runner executed {res['playbook']} for org {eff_org} (check_mode={res['check_mode']}, status={res['status']})")
    return RedirectResponse(f"/integrations/enterprise?org_id={eff_org}&msg={quote('Ansible run ' + res['status'])}", status_code=303)


@router.post("/integrations/enterprise/cloud/save")
def enterprise_cloud_save(
    org_id: int = Form(...),
    provider: str = Form(...),
    label: str = Form(""),
    enabled: str = Form(""),
    auth_mode: str = Form("iam_role"),
    account_or_project: str = Form(""),
    region: str = Form(""),
    partition: str = Form("commercial"),
    credentials_secret: str = Form(""),
    u=Depends(user),
):
    eff_org = _authorize_web(u, org_id)
    try:
        save_cloud_connector(
            eff_org,
            provider=provider,
            label=label,
            enabled=bool(enabled),
            auth_mode=auth_mode,
            account_or_project=account_or_project,
            region=region,
            partition=partition,
            credentials_secret=credentials_secret,
            actor=u["username"],
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"Updated {provider.upper()} live inventory connector for org {eff_org} (enabled={bool(enabled)})")
    return RedirectResponse(f"/integrations/enterprise?org_id={eff_org}&msg={quote('Saved ' + provider.upper() + ' connector settings')}", status_code=303)


@router.post("/integrations/enterprise/cloud/sync")
def enterprise_cloud_sync(
    org_id: int = Form(...),
    provider: str = Form(...),
    dry_run: str = Form(""),
    u=Depends(user),
):
    eff_org = _authorize_web(u, org_id)
    try:
        res = sync_cloud_inventory(eff_org, provider, dry_run=bool(dry_run), actor=u["username"])
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    audit(u, f"{provider.upper()} cloud inventory sync for org {eff_org}: {res['status']} ({res['message']})")
    return RedirectResponse(f"/integrations/enterprise?org_id={eff_org}&msg={quote(res['message'])}", status_code=303)


# ---------------------------------------------------------------------------
# Integrator API (/api/v1/connectors/*)
# ---------------------------------------------------------------------------
@router.get("/api/v1/connectors/status")
def api_connectors_status(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "assets:read")
    allowed = sorted(_allowed_orgs_for_token(tok))
    org_id = allowed[0] if allowed else int(tok.get("org_id") or 0)
    if not org_id:
        raise apiq.ApiError(404, "not_found", "No organization in token scope")
    falcon = get_falcon_config(org_id)
    ansible = get_ansible_config(org_id)
    clouds = {p: get_cloud_connector(org_id, p) for p in CLOUD_PROVIDERS}
    apiq.log_read(tok, f"connectors status org {org_id}", 1)
    return {
        "org_id": org_id,
        "falcon": {
            "enabled": bool(falcon["enabled"]),
            "base_url": falcon["base_url"],
            "secret_set": bool(falcon["secret_set"]),
            "sync_spotlight": bool(falcon["sync_spotlight"]),
            "last_status": falcon["last_status"],
            "last_sync_at": falcon["last_sync_at"],
        },
        "ansible": {
            "env_enabled": bool(ansible["env_enabled"]),
            "enabled": bool(ansible["enabled"]),
            "default_timeout_sec": ansible["default_timeout_sec"],
        },
        "cloud": {
            p: {
                "enabled": bool(c["enabled"]),
                "auth_mode": c["auth_mode"],
                "account_or_project": c["account_or_project"],
                "region": c["region"],
                "partition": c["partition"],
                "secret_set": bool(c["secret_set"]),
                "last_status": c["last_status"],
                "last_sync_at": c["last_sync_at"],
            }
            for p, c in clouds.items()
        },
    }


@router.get("/api/v1/connectors/falcon/hosts")
def api_list_falcon_hosts(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "assets:read")
    allowed = sorted(_allowed_orgs_for_token(tok))
    if not allowed:
        rows = []
    else:
        rows = ten.q_raw(
            "SELECT id,org_id,device_id,asset_id,hostname,platform,os_version,sensor_version,"
            "local_ip,external_ip,containment_status,spotlight_vulns,last_seen,synced_at "
            "FROM falcon_hosts WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY id",
            (json.dumps(allowed),),
        )
    return apiq.listing_py(request, tok, "connectors/falcon/hosts", rows, COLS_FALCON_HOSTS, tuple(c[0] for c in COLS_FALCON_HOSTS))


@router.get("/api/v1/connectors/ansible/runs")
def api_list_ansible_runs(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "assets:read")
    allowed = sorted(_allowed_orgs_for_token(tok))
    if not allowed:
        rows = []
    else:
        rows = ten.q_raw(
            "SELECT id,org_id,queue_job_id,playbook,status,rc,target_count,check_mode,actor,started_at,finished_at "
            "FROM ansible_runner_runs WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY id",
            (json.dumps(allowed),),
        )
    return apiq.listing_py(request, tok, "connectors/ansible/runs", rows, COLS_ANSIBLE_RUNS, tuple(c[0] for c in COLS_ANSIBLE_RUNS))


@router.get("/api/v1/connectors/cloud/resources")
def api_list_cloud_resources(request: Request, provider: str = ""):
    from . import apiq

    tok = ten.api_auth(request, "assets:read")
    allowed = sorted(_allowed_orgs_for_token(tok))
    if not allowed:
        rows = []
    else:
        prov = provider.strip().lower()
        if prov in CLOUD_PROVIDERS:
            rows = ten.q_raw(
                "SELECT id,org_id,provider,account_or_project,region,resource_type,resource_id,name,state,synced_at "
                "FROM cloud_inv_resources WHERE org_id IN (SELECT value FROM json_each(?)) AND provider=? ORDER BY id",
                (json.dumps(allowed), prov),
            )
        else:
            rows = ten.q_raw(
                "SELECT id,org_id,provider,account_or_project,region,resource_type,resource_id,name,state,synced_at "
                "FROM cloud_inv_resources WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY id",
                (json.dumps(allowed),),
            )
    return apiq.listing_py(request, tok, "connectors/cloud/resources", rows, COLS_CLOUD_RESOURCES, tuple(c[0] for c in COLS_CLOUD_RESOURCES))


# ── Pillar 95: Enterprise EDR, Ansible & Cloud Connector Health Auditor ───────

def audit_enterprise_connector_health(*, top_n: int = 25) -> dict:
    """Audit Falcon EDR connectors/hosts, cloud inventory connectors, and Ansible runner runs for sync failures, stale >48h syncs, and failed runs."""
    from datetime import datetime, timezone, timedelta
    now_dt = datetime.now(timezone.utc)
    stale_cut = (now_dt - timedelta(hours=48)).isoformat()
    try:
        falcon = [dict(r) for r in q("SELECT id, org_id, enabled, last_sync_at, last_status, last_message FROM falcon_connectors WHERE enabled=1 LIMIT 200")]
    except Exception:
        falcon = []
    try:
        cloud_c = [dict(r) for r in q("SELECT id, org_id, provider, label, enabled, last_sync_at, last_status, last_message FROM cloud_inv_connectors WHERE enabled=1 LIMIT 200")]
    except Exception:
        cloud_c = []
    try:
        ans_runs = [dict(r) for r in q("SELECT id, org_id, playbook, status, rc, finished_at FROM ansible_runner_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        ans_runs = []
    try:
        contained = [dict(r) for r in q("SELECT id, hostname, containment_status, spotlight_vulns FROM falcon_hosts WHERE lower(containment_status) != 'normal' OR spotlight_vulns >= 10 LIMIT 500")]
    except Exception:
        contained = []
    failed_conns = []
    stale_conns = []
    for c in falcon:
        st = (c.get("last_status") or "").lower()
        if st in ("error", "failed"):
            failed_conns.append(("falcon", c.get("id"), c.get("last_message") or st))
        elif not (c.get("last_sync_at") or "").strip() or (c.get("last_sync_at") or "") < stale_cut:
            stale_conns.append(("falcon", c.get("id"), c.get("last_sync_at") or "never"))
    for c in cloud_c:
        st = (c.get("last_status") or "").lower()
        if st in ("error", "failed"):
            failed_conns.append((c.get("provider") or "cloud", c.get("id"), c.get("last_message") or st))
        elif not (c.get("last_sync_at") or "").strip() or (c.get("last_sync_at") or "") < stale_cut:
            stale_conns.append((c.get("provider") or "cloud", c.get("id"), c.get("last_sync_at") or "never"))
    failed_ans = [r for r in ans_runs if (r.get("status") or "").lower() in ("failed", "error") or (r.get("rc") is not None and int(r.get("rc") or 0) != 0)]
    findings = []
    for kind, cid, msg in failed_conns[:top_n]:
        findings.append({
            "severity": "high",
            "category": "enterprise_connector_sync_error",
            "connector": f"{kind}#{cid}",
            "detail": f"Enabled {kind} connector #{cid} failed last sync: {msg}.",
        })
    for kind, cid, ts in stale_conns[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "enterprise_connector_stale_sync",
            "connector": f"{kind}#{cid}",
            "detail": f"Enabled {kind} connector #{cid} has stale or missing sync (>48h, last_sync_at={ts}).",
        })
    for r in failed_ans[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "failed_ansible_runner_run",
            "run_id": r.get("id"),
            "detail": f"Ansible runner run #{r.get('id')} ({r.get('playbook')}) failed (status={r.get('status')}, rc={r.get('rc')}).",
        })
    for h in contained[:top_n]:
        findings.append({
            "severity": "high",
            "category": "edr_contained_or_high_vuln_host",
            "host_id": h.get("id"),
            "detail": f"EDR host '{h.get('hostname') or h.get('id')}' containment={h.get('containment_status')} spotlight_vulns={h.get('spotlight_vulns')}.",
        })
    score = 100
    score -= min(35, len(failed_conns) * 15)
    score -= min(25, len(stale_conns) * 10)
    score -= min(20, len(failed_ans) * 10)
    score -= min(20, len(contained) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.enterprise_connector_health.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_falcon_connectors": len(falcon),
            "enabled_cloud_connectors": len(cloud_c),
            "failed_connectors": len(failed_conns),
            "stale_connectors": len(stale_conns),
            "ansible_runs": len(ans_runs),
            "failed_ansible_runs": len(failed_ans),
            "edr_flagged_hosts": len(contained),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/enterprise-connector-health-audit")
def api_enterprise_connector_health_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    ten.api_auth(request, "compliance:read")
    data = audit_enterprise_connector_health(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Enterprise EDR, Ansible & Cloud Connector Health ({data['grade']} / {data['score']})",
            f"- Enabled Connectors: {sm['enabled_falcon_connectors'] + sm['enabled_cloud_connectors']} (failed {sm['failed_connectors']}, stale {sm['stale_connectors']}) | Failed Ansible Runs: {sm['failed_ansible_runs']} | EDR Flagged Hosts: {sm['edr_flagged_hosts']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
