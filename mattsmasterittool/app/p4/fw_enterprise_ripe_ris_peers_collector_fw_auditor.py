"""Live Zero-Key RIPE Stat RIS-Peers BGP Collector & RRC Visibility FW Auditor (FWV201A)."""
from __future__ import annotations

import http.client
import json
import re
import sqlite3
import time
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_RIPE_STAT_HOST = "stat.ripe.net"
_MAX_RIS_BYTES = 524288
_DEFAULT_RESOURCE = "1.1.1.0/24"
_RES_RE = re.compile(r"^[A-Za-z0-9:./_-]{1,64}$")

TABLE = "fw_enterprise_ripe_ris_peers_collector_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("target_resource", "Audited prefix or ASN resource", "text"),
    ("rrc_count", "Number of active RIPE RIS Route Collectors", "int"),
    ("total_peers", "Total BGP peering sessions across RRCs", "int"),
    ("min_rrc_threshold", "Minimum required RRC visibility count", "int"),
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
            target_resource TEXT NOT NULL DEFAULT '',
            rrc_count INTEGER NOT NULL DEFAULT 0,
            total_peers INTEGER NOT NULL DEFAULT 0,
            min_rrc_threshold INTEGER NOT NULL DEFAULT 10,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _sanitize_resource(raw: str) -> str:
    val = (raw or _DEFAULT_RESOURCE).strip()
    if not _RES_RE.match(val):
        raise ValueError("Invalid BGP resource identifier")
    return val


def fetch_ripe_ris_peers(resource: str = _DEFAULT_RESOURCE, timeout: int = 10) -> Dict[str, Any]:
    """Fetch live RIPE Stat RIS-Peers collector inventory (zero-key, SSRF-locked, bounded)."""
    res = _sanitize_resource(resource)
    qs = urllib.parse.urlencode({"resource": res})
    path = f"/data/ris-peers/data.json?{qs}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_RIPE_STAT_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "MMIT-RIPE-RIS-Peers/1.0"})
        resp = conn.getresponse()
        raw = resp.read(_MAX_RIS_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "target_resource": res,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    peers = (data.get("data") or {}).get("peers") or {}
    rrc_count = len(peers) if isinstance(peers, dict) else 0
    total_peers = sum(len(v) for v in peers.values() if isinstance(v, list)) if isinstance(peers, dict) else 0
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "target_resource": res,
        "rrc_count": rrc_count,
        "total_peers": total_peers,
        "api_status": str(data.get("status") or ""),
    }


def evaluate_ris_peers_posture(record: Dict[str, Any], min_rrc_threshold: int = 10) -> Dict[str, Any]:
    """Score RIPE RIS collector visibility for global BGP hijack/blackhole telemetry."""
    findings: List[Dict[str, str]] = []
    risk = 0
    rrc_count = int(record.get("rrc_count", 0))
    total_peers = int(record.get("total_peers", 0))
    if not record.get("ok"):
        findings.append(
            {
                "code": "ripe_ris_peers_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "RIPE Stat ris-peers query failed"),
            }
        )
        risk += 50
    else:
        if rrc_count < min_rrc_threshold:
            findings.append(
                {
                    "code": "ris_collector_rrc_below_threshold",
                    "severity": "high",
                    "detail": f"Only {rrc_count} RRCs active (minimum required: {min_rrc_threshold})",
                }
            )
            risk += 35
        if total_peers < 50:
            findings.append(
                {
                    "code": "ris_collector_peer_count_low",
                    "severity": "medium",
                    "detail": f"Only {total_peers} RIS BGP peers reported",
                }
            )
            risk += 25
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.ripe_ris_peers.v1",
        "target_resource": record.get("target_resource", _DEFAULT_RESOURCE),
        "rrc_count": rrc_count,
        "total_peers": total_peers,
        "min_rrc_threshold": min_rrc_threshold,
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-ripe-ris-peers/audit")
async def api_ripe_ris_peers_audit(request: Request) -> JSONResponse:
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
    resource = str(payload.get("target_resource") or _DEFAULT_RESOURCE)
    min_rrc = int(payload.get("min_rrc_threshold", 10))
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_ripe_ris_peers(resource)
    else:
        rec = {
            "ok": True,
            "target_resource": _sanitize_resource(resource),
            "rrc_count": int(payload.get("rrc_count", 23)),
            "total_peers": int(payload.get("total_peers", 1400)),
        }
    result = evaluate_ris_peers_posture(rec, min_rrc_threshold=min_rrc)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-ripe-ris-peers/report.md")
async def md_ripe_ris_peers_report() -> PlainTextResponse:
    lines = [
        "# RIPE Stat RIS-Peers BGP Collector & RRC Visibility Audit",
        "",
        "- Endpoint: `https://stat.ripe.net/data/ris-peers/data.json` (zero-key, SSRF-locked)",
        "- Checks: active RRC count threshold, BGP peering session depth for hijack/RTBH monitoring",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
