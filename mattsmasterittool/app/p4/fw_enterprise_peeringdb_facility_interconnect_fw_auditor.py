"""Live Zero-Key PeeringDB Colocation Facility & Interconnect FW Auditor (FWV204A)."""
from __future__ import annotations

import http.client
import json
import sqlite3
import time
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_PEERINGDB_HOST = "www.peeringdb.com"
_MAX_PDB_BYTES = 131072
_DEFAULT_FAC_ID = 1

TABLE = "fw_enterprise_peeringdb_facility_interconnect_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("facility_id", "PeeringDB numeric facility ID", "int"),
    ("facility_name", "Colocation facility display name", "text"),
    ("city", "Facility city", "text"),
    ("country_code", "Facility ISO country code", "text"),
    ("net_count", "Number of peering networks present in facility", "int"),
    ("ix_count", "Number of IXPs present in facility", "int"),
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
            facility_id INTEGER NOT NULL DEFAULT 1,
            facility_name TEXT NOT NULL DEFAULT '',
            city TEXT NOT NULL DEFAULT '',
            country_code TEXT NOT NULL DEFAULT '',
            net_count INTEGER NOT NULL DEFAULT 0,
            ix_count INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def fetch_peeringdb_facility(facility_id: int = _DEFAULT_FAC_ID, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live PeeringDB colocation facility metadata (zero-key, SSRF-locked, bounded)."""
    fid = int(facility_id)
    if fid < 1 or fid > 1000000:
        raise ValueError("facility_id out of valid range")
    path = f"/api/fac?id={fid}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_PEERINGDB_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "MMIT-PeeringDB-Fac/1.0"})
        resp = conn.getresponse()
        raw = resp.read(_MAX_PDB_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "facility_id": fid,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    rows = data.get("data") or []
    if not rows:
        return {
            "ok": False,
            "status_code": 404,
            "elapsed_ms": elapsed_ms,
            "facility_id": fid,
            "error": "Facility not found in PeeringDB",
        }
    row = rows[0]
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "facility_id": int(row.get("id") or fid),
        "facility_name": str(row.get("name") or ""),
        "city": str(row.get("city") or ""),
        "country_code": str(row.get("country") or ""),
        "net_count": int(row.get("net_count") or 0),
        "ix_count": int(row.get("ix_count") or 0),
    }


def evaluate_facility_interconnect_posture(
    record: Dict[str, Any], min_net_diversity: int = 5
) -> Dict[str, Any]:
    """Score colocation facility peering diversity and interconnect resilience."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "peeringdb_facility_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "PeeringDB facility query failed"),
            }
        )
        risk += 50
    else:
        net_count = int(record.get("net_count", 0))
        ix_count = int(record.get("ix_count", 0))
        if net_count < min_net_diversity:
            findings.append(
                {
                    "code": "facility_low_carrier_diversity",
                    "severity": "high",
                    "detail": f"Facility has only {net_count} networks (min required: {min_net_diversity})",
                }
            )
            risk += 35
        if ix_count < 1:
            findings.append(
                {
                    "code": "facility_no_ixp_fabric",
                    "severity": "medium",
                    "detail": "No Internet Exchange Point fabric present in colocation facility",
                }
            )
            risk += 20
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.peeringdb_facility_interconnect.v1",
        "facility_id": int(record.get("facility_id", _DEFAULT_FAC_ID)),
        "facility_name": str(record.get("facility_name", "")),
        "city": str(record.get("city", "")),
        "country_code": str(record.get("country_code", "")),
        "net_count": int(record.get("net_count", 0)),
        "ix_count": int(record.get("ix_count", 0)),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-peeringdb-facility-interconnect/audit")
async def api_peeringdb_fac_audit(request: Request) -> JSONResponse:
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
    fid = int(payload.get("facility_id", _DEFAULT_FAC_ID))
    min_nets = int(payload.get("min_net_diversity", 5))
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_peeringdb_facility(fid)
    else:
        rec = {
            "ok": True,
            "facility_id": fid,
            "facility_name": str(payload.get("facility_name") or "Example Colocation DC1"),
            "city": str(payload.get("city") or "Example City"),
            "country_code": str(payload.get("country_code") or "US"),
            "net_count": int(payload.get("net_count", 50)),
            "ix_count": int(payload.get("ix_count", 2)),
        }
    result = evaluate_facility_interconnect_posture(rec, min_net_diversity=min_nets)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-peeringdb-facility-interconnect/report.md")
async def md_peeringdb_fac_report() -> PlainTextResponse:
    lines = [
        "# PeeringDB Colocation Facility & Cross-Connect Interconnect Audit",
        "",
        "- Endpoint: `https://www.peeringdb.com/api/fac?id=<facility_id>` (zero-key, SSRF-locked)",
        "- Checks: carrier/network diversity threshold, local IXP fabric availability",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
