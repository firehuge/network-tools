"""Live Zero-Key RIPE NCC RDAP IP/Prefix Allocation & Contact-Entity FW Auditor (FWV200A)."""
from __future__ import annotations

import http.client
import ipaddress
import json
import sqlite3
import time
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_RIPE_RDAP_HOST = "rdap.db.ripe.net"
_MAX_RDAP_BYTES = 131072
_DEFAULT_PREFIX = "193.0.0.0/21"

TABLE = "fw_enterprise_ripe_rdap_ip_allocation_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("target_prefix", "Audited IP address or CIDR prefix", "text"),
    ("rdap_handle", "RIPE RDAP range handle", "text"),
    ("net_name", "Registered network name", "text"),
    ("country_code", "Registered ISO country code", "text"),
    ("allocation_type", "RIPE allocation type (e.g. ASSIGNED PA)", "text"),
    ("status_list", "Comma-separated RDAP status flags", "text"),
    ("entity_count", "Number of RDAP contact entities", "int"),
    ("abuse_contact_present", "Whether an abuse contact entity exists", "bool"),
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
            rdap_handle TEXT NOT NULL DEFAULT '',
            net_name TEXT NOT NULL DEFAULT '',
            country_code TEXT NOT NULL DEFAULT '',
            allocation_type TEXT NOT NULL DEFAULT '',
            status_list TEXT NOT NULL DEFAULT '',
            entity_count INTEGER NOT NULL DEFAULT 0,
            abuse_contact_present INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _normalize_target(raw: str) -> str:
    cleaned = (raw or _DEFAULT_PREFIX).strip()
    if "/" in cleaned:
        return str(ipaddress.ip_network(cleaned, strict=False))
    return str(ipaddress.ip_address(cleaned))


def fetch_ripe_rdap_ip(target: str = _DEFAULT_PREFIX, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live RIPE NCC RDAP allocation metadata (zero-key, SSRF-locked, bounded)."""
    norm = _normalize_target(target)
    path = f"/ip/{norm}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_RIPE_RDAP_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": "MMIT-RIPE-RDAP-Auditor/1.0",
                "Accept": "application/rdap+json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_RDAP_BYTES)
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

    entities = data.get("entities") or []
    abuse_present = False
    for ent in entities:
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "abuse" in roles:
            abuse_present = True
            break
        for sub in ent.get("entities") or []:
            sub_roles = [str(r).lower() for r in (sub.get("roles") or [])]
            if "abuse" in sub_roles:
                abuse_present = True
                break
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "target_prefix": norm,
        "rdap_handle": str(data.get("handle") or ""),
        "net_name": str(data.get("name") or ""),
        "country_code": str(data.get("country") or ""),
        "allocation_type": str(data.get("type") or ""),
        "status_list": [str(s) for s in (data.get("status") or [])],
        "entity_count": len(entities),
        "abuse_contact_present": abuse_present,
    }


def evaluate_ripe_rdap_posture(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score RIPE NCC RDAP prefix allocation posture for firewall egress/allow-list hygiene."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "ripe_rdap_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "RDAP query failed"),
            }
        )
        risk += 45
    else:
        statuses = [s.lower() for s in (record.get("status_list") or [])]
        if "active" not in statuses:
            findings.append(
                {
                    "code": "ripe_rdap_prefix_not_active",
                    "severity": "high",
                    "detail": f"Prefix status {statuses or ['none']} is not active",
                }
            )
            risk += 35
        if not record.get("abuse_contact_present"):
            findings.append(
                {
                    "code": "ripe_rdap_missing_abuse_contact",
                    "severity": "medium",
                    "detail": "No abuse role entity published in RIPE RDAP record",
                }
            )
            risk += 20
        if not record.get("allocation_type"):
            findings.append(
                {
                    "code": "ripe_rdap_missing_allocation_type",
                    "severity": "low",
                    "detail": "RIPE RDAP allocation type field is empty",
                }
            )
            risk += 10
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.ripe_rdap_allocation.v1",
        "target_prefix": record.get("target_prefix", _DEFAULT_PREFIX),
        "rdap_handle": record.get("rdap_handle", ""),
        "net_name": record.get("net_name", ""),
        "country_code": record.get("country_code", ""),
        "allocation_type": record.get("allocation_type", ""),
        "status_list": record.get("status_list", []),
        "entity_count": int(record.get("entity_count", 0)),
        "abuse_contact_present": bool(record.get("abuse_contact_present", False)),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-ripe-rdap-allocation/audit")
async def api_ripe_rdap_audit(request: Request) -> JSONResponse:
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
    target = str(payload.get("target_prefix") or _DEFAULT_PREFIX)
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_ripe_rdap_ip(target)
    else:
        norm = _normalize_target(target)
        rec = {
            "ok": True,
            "target_prefix": norm,
            "rdap_handle": str(payload.get("rdap_handle") or "198.51.100.0 - 198.51.100.255"),
            "net_name": str(payload.get("net_name") or "EXAMPLE-RIPE-NET"),
            "country_code": str(payload.get("country_code") or "NL"),
            "allocation_type": str(payload.get("allocation_type") or "ASSIGNED PA"),
            "status_list": payload.get("status_list") if isinstance(payload.get("status_list"), list) else ["active"],
            "entity_count": int(payload.get("entity_count", 3)),
            "abuse_contact_present": bool(payload.get("abuse_contact_present", True)),
        }
    result = evaluate_ripe_rdap_posture(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-ripe-rdap-allocation/report.md")
async def md_ripe_rdap_report() -> PlainTextResponse:
    lines = [
        "# RIPE NCC RDAP IP Allocation & Contact-Entity Firewall Audit",
        "",
        "- Endpoint: `https://rdap.db.ripe.net/ip/<prefix>` (zero-key, SSRF-locked)",
        "- Checks: active delegation status, abuse-role entity presence, allocation-type hygiene",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
