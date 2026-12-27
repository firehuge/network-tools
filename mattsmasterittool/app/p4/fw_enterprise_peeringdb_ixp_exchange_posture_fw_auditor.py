"""Live Zero-Key PeeringDB IXP Exchange Posture, IPv6 & Diversity FW Auditor (FWV208A)."""
from __future__ import annotations

import http.client
import json
import sqlite3
import time
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_PDB_HOST = "www.peeringdb.com"
_MAX_PDB_BYTES = 65536
_DEFAULT_IX_ID = 1

TABLE = "fw_enterprise_peeringdb_ixp_exchange_posture_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("ix_id", "PeeringDB IXP identifier", "int"),
    ("ix_name", "Internet Exchange Point name", "text"),
    ("country", "ISO-3166 country code", "text"),
    ("net_count", "Number of connected peer ASNs", "int"),
    ("fac_count", "Number of physical colocation facilities", "int"),
    ("proto_ipv6", "Whether IPv6 peering LAN is enabled", "bool"),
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
            ix_id INTEGER NOT NULL DEFAULT 0,
            ix_name TEXT NOT NULL DEFAULT '',
            country TEXT NOT NULL DEFAULT '',
            net_count INTEGER NOT NULL DEFAULT 0,
            fac_count INTEGER NOT NULL DEFAULT 0,
            proto_ipv6 INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _sanitize_ix_id(raw: Any) -> int:
    val = int(raw if raw is not None else _DEFAULT_IX_ID)
    if val < 1 or val > 1000000:
        raise ValueError("IXP id out of valid range")
    return val


def fetch_peeringdb_ixp(ix_id: int = _DEFAULT_IX_ID, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live PeeringDB IXP exchange record (zero-key, SSRF-locked, bounded)."""
    ix_num = _sanitize_ix_id(ix_id)
    path = f"/api/ix?id={ix_num}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_PDB_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": "MMIT-PeeringDB-IX/1.0",
                "Accept": "application/json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_PDB_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "ix_id": ix_num,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    rows = data.get("data") or []
    if not rows:
        return {
            "ok": True,
            "status_code": 200,
            "elapsed_ms": elapsed_ms,
            "ix_id": ix_num,
            "found": False,
            "ix_name": "",
            "country": "",
            "net_count": 0,
            "fac_count": 0,
            "proto_ipv6": False,
        }
    row = rows[0]
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "ix_id": int(row.get("id") or ix_num),
        "found": True,
        "ix_name": str(row.get("name") or ""),
        "country": str(row.get("country") or ""),
        "net_count": int(row.get("net_count") or 0),
        "fac_count": int(row.get("fac_count") or 0),
        "proto_ipv6": bool(row.get("proto_ipv6", False)),
    }


def evaluate_peeringdb_ixp_posture(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score IXP peering fabric resilience, IPv6 support, and physical facility diversity."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "peeringdb_ixp_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "PeeringDB IXP API lookup failed"),
            }
        )
        risk += 50
    elif not record.get("found", True):
        findings.append(
            {
                "code": "ixp_not_found_in_peeringdb",
                "severity": "high",
                "detail": "IXP identifier not registered in PeeringDB",
            }
        )
        risk += 45
    else:
        if not record.get("proto_ipv6"):
            findings.append(
                {
                    "code": "ixp_missing_ipv6_peering_lan",
                    "severity": "medium",
                    "detail": "IXP does not advertise IPv6 peering LAN support (OMB M-21-07 gap)",
                }
            )
            risk += 25
        if int(record.get("fac_count") or 0) < 2:
            findings.append(
                {
                    "code": "ixp_single_facility_spof",
                    "severity": "medium",
                    "detail": "IXP spans fewer than 2 physical colocation facilities (single-site SPOF)",
                }
            )
            risk += 25
        if int(record.get("net_count") or 0) < 10:
            findings.append(
                {
                    "code": "ixp_low_peer_density",
                    "severity": "low",
                    "detail": "IXP has fewer than 10 registered peering networks",
                }
            )
            risk += 15
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.peeringdb_ixp_exchange_posture.v1",
        "ix_id": int(record.get("ix_id", _DEFAULT_IX_ID)),
        "ix_name": str(record.get("ix_name", "")),
        "country": str(record.get("country", "")),
        "net_count": int(record.get("net_count", 0)),
        "fac_count": int(record.get("fac_count", 0)),
        "proto_ipv6": bool(record.get("proto_ipv6", False)),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-peeringdb-ixp-exchange-posture/audit")
async def api_pdb_ixp_audit(request: Request) -> JSONResponse:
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
    ix_id = _sanitize_ix_id(payload.get("ix_id", _DEFAULT_IX_ID))
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_peeringdb_ixp(ix_id)
    else:
        rec = {
            "ok": True,
            "found": bool(payload.get("found", True)),
            "ix_id": ix_id,
            "ix_name": str(payload.get("ix_name") or "Example IX"),
            "country": str(payload.get("country") or "US"),
            "net_count": int(payload.get("net_count", 150)),
            "fac_count": int(payload.get("fac_count", 3)),
            "proto_ipv6": bool(payload.get("proto_ipv6", True)),
        }
    result = evaluate_peeringdb_ixp_posture(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-peeringdb-ixp-exchange-posture/report.md")
async def md_pdb_ixp_report() -> PlainTextResponse:
    lines = [
        "# PeeringDB IXP Exchange Posture & Diversity Audit",
        "",
        "- Endpoint: `https://www.peeringdb.com/api/ix?id=<ix_id>` (zero-key, SSRF-locked)",
        "- Checks: IPv6 peering LAN, multi-facility diversity, peer density",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
