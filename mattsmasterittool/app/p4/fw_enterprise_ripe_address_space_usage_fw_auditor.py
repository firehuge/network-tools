"""Live Zero-Key RIPE Stat Address-Space-Usage IPv4 Allocation FW Auditor (FWV202A)."""
from __future__ import annotations

import http.client
import ipaddress
import json
import sqlite3
import time
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_RIPE_STAT_HOST = "stat.ripe.net"
_MAX_USAGE_BYTES = 262144
_DEFAULT_PREFIX = "193.0.0.0/21"

TABLE = "fw_enterprise_ripe_address_space_usage_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("target_prefix", "Audited IPv4 CIDR prefix", "text"),
    ("allocation_count", "Number of RIR allocations covering prefix", "int"),
    ("assignment_count", "Number of sub-assignments in prefix", "int"),
    ("assigned_ips", "Total assigned IPv4 addresses reported", "int"),
    ("primary_status", "Primary RIR assignment status (e.g. ASSIGNED PA)", "text"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("posture_grade", "Compliance posture verdict", "text"),
    ("findings_json", "JSON array of findings", "text"),
    ("created_at", "UTC timestamp of audit", "datetime"),
]


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL DEFAULT 1,
            target_prefix TEXT NOT NULL DEFAULT '',
            allocation_count INTEGER NOT NULL DEFAULT 0,
            assignment_count INTEGER NOT NULL DEFAULT 0,
            assigned_ips INTEGER NOT NULL DEFAULT 0,
            primary_status TEXT NOT NULL DEFAULT '',
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _normalize_prefix(raw: str) -> str:
    cleaned = (raw or _DEFAULT_PREFIX).strip()
    return str(ipaddress.ip_network(cleaned, strict=False))


def fetch_ripe_address_space_usage(prefix: str = _DEFAULT_PREFIX, timeout: int = 10) -> Dict[str, Any]:
    """Fetch live RIPE Stat address-space-usage data (zero-key, SSRF-locked, bounded)."""
    norm = _normalize_prefix(prefix)
    qs = urllib.parse.urlencode({"resource": norm})
    path = f"/data/address-space-usage/data.json?{qs}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_RIPE_STAT_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "MMIT-RIPE-AddrUsage/1.0"})
        resp = conn.getresponse()
        raw = resp.read(_MAX_USAGE_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "target_prefix": norm,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    body = data.get("data") or {}
    allocs = body.get("allocations") or []
    assigns = body.get("assignments") or []
    ip_stats = body.get("ip_stats") or []
    assigned_ips = sum(int(item.get("ips", 0)) for item in ip_stats if isinstance(item, dict))
    primary_status = str(ip_stats[0].get("status", "")) if ip_stats and isinstance(ip_stats[0], dict) else ""
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "target_prefix": norm,
        "allocation_count": len(allocs),
        "assignment_count": len(assigns),
        "assigned_ips": assigned_ips,
        "primary_status": primary_status,
    }


def evaluate_address_space_usage(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score RIPE address-space allocation/assignment hygiene for firewall NAT/egress blocks."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "ripe_address_space_usage_failed",
                "severity": "high",
                "detail": str(record.get("error") or "RIPE Stat address-space-usage query failed"),
            }
        )
        risk += 50
    else:
        if int(record.get("allocation_count", 0)) == 0:
            findings.append(
                {
                    "code": "prefix_missing_rir_allocation",
                    "severity": "high",
                    "detail": "No parent RIR allocation found for audited prefix",
                }
            )
            risk += 35
        if int(record.get("assigned_ips", 0)) == 0:
            findings.append(
                {
                    "code": "prefix_zero_assigned_ips",
                    "severity": "medium",
                    "detail": "Zero assigned IPv4 addresses reported in RIPE database",
                }
            )
            risk += 25
        if not str(record.get("primary_status", "")).strip():
            findings.append(
                {
                    "code": "prefix_missing_assignment_status",
                    "severity": "low",
                    "detail": "Primary RIR assignment status is empty",
                }
            )
            risk += 10
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.ripe_address_space_usage.v1",
        "target_prefix": record.get("target_prefix", _DEFAULT_PREFIX),
        "allocation_count": int(record.get("allocation_count", 0)),
        "assignment_count": int(record.get("assignment_count", 0)),
        "assigned_ips": int(record.get("assigned_ips", 0)),
        "primary_status": str(record.get("primary_status", "")),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-ripe-address-space-usage/audit")
async def api_ripe_addr_usage_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    org_id = int(orgs[0]) if orgs else 1
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    prefix = str(payload.get("target_prefix") or _DEFAULT_PREFIX)
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_ripe_address_space_usage(prefix)
    else:
        rec = {
            "ok": True,
            "target_prefix": _normalize_prefix(prefix),
            "allocation_count": int(payload.get("allocation_count", 1)),
            "assignment_count": int(payload.get("assignment_count", 1)),
            "assigned_ips": int(payload.get("assigned_ips", 2048)),
            "primary_status": str(payload.get("primary_status") or "ASSIGNED PA"),
        }
    result = evaluate_address_space_usage(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-ripe-address-space-usage/report.md")
async def md_ripe_addr_usage_report() -> PlainTextResponse:
    lines = [
        "# RIPE Stat Address-Space-Usage IPv4 Allocation Audit",
        "",
        "- Endpoint: `https://stat.ripe.net/data/address-space-usage/data.json` (zero-key, SSRF-locked)",
        "- Checks: parent RIR allocation presence, assigned IP count, primary status hygiene",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
