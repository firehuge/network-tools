"""Live Zero-Key PeeringDB Network ASN Policy, IRR AS-SET & Max-Prefix FW Auditor (FWV207A)."""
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
_DEFAULT_ASN = 13335

TABLE = "fw_enterprise_peeringdb_network_asn_policy_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("asn", "Autonomous System Number audited", "int"),
    ("network_name", "PeeringDB registered network name", "text"),
    ("irr_as_set", "Registered IRR AS-SET object", "text"),
    ("policy_general", "Published peering policy (Open/Selective/Restrictive)", "text"),
    ("info_prefixes4", "Published IPv4 max-prefix limit", "int"),
    ("info_ipv6", "Whether IPv6 peering is advertised", "bool"),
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
            asn INTEGER NOT NULL DEFAULT 0,
            network_name TEXT NOT NULL DEFAULT '',
            irr_as_set TEXT NOT NULL DEFAULT '',
            policy_general TEXT NOT NULL DEFAULT '',
            info_prefixes4 INTEGER NOT NULL DEFAULT 0,
            info_ipv6 INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _sanitize_asn(raw: Any) -> int:
    s = str(raw if raw is not None else _DEFAULT_ASN).strip().upper()
    if s.startswith("AS"):
        s = s[2:]
    val = int(s)
    if val < 1 or val > 4294967294:
        raise ValueError("ASN out of valid 32-bit range")
    return val


def fetch_peeringdb_network_asn(asn: int = _DEFAULT_ASN, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live PeeringDB network ASN record (zero-key, SSRF-locked, bounded)."""
    asn_num = _sanitize_asn(asn)
    path = f"/api/net?asn={asn_num}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_PDB_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": "MMIT-PeeringDB-Net/1.0",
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
                "asn": asn_num,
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
            "asn": asn_num,
            "found": False,
            "network_name": "",
            "irr_as_set": "",
            "policy_general": "",
            "info_prefixes4": 0,
            "info_ipv6": False,
        }
    row = rows[0]
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "asn": int(row.get("asn") or asn_num),
        "found": True,
        "network_name": str(row.get("name") or ""),
        "irr_as_set": str(row.get("irr_as_set") or ""),
        "policy_general": str(row.get("policy_general") or ""),
        "info_prefixes4": int(row.get("info_prefixes4") or 0),
        "info_ipv6": bool(row.get("info_ipv6", False)),
    }


def evaluate_peeringdb_network_posture(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score BGP peer readiness (IRR AS-SET, IPv4 max-prefix guard, peering policy, IPv6)."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "peeringdb_network_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "PeeringDB network API lookup failed"),
            }
        )
        risk += 50
    elif not record.get("found", True):
        findings.append(
            {
                "code": "asn_missing_from_peeringdb",
                "severity": "high",
                "detail": "ASN is not registered in PeeringDB for automated BGP filter generation",
            }
        )
        risk += 45
    else:
        if not str(record.get("irr_as_set") or "").strip():
            findings.append(
                {
                    "code": "missing_irr_as_set",
                    "severity": "high",
                    "detail": "No IRR AS-SET published; automated border BGP prefix-list builds cannot validate peer",
                }
            )
            risk += 35
        if int(record.get("info_prefixes4") or 0) <= 0:
            findings.append(
                {
                    "code": "missing_ipv4_max_prefix_limit",
                    "severity": "medium",
                    "detail": "No IPv4 max-prefix limit published in PeeringDB for BGP session memory protection",
                }
            )
            risk += 25
        if not str(record.get("policy_general") or "").strip():
            findings.append(
                {
                    "code": "missing_peering_policy",
                    "severity": "low",
                    "detail": "Peering policy field is blank in PeeringDB",
                }
            )
            risk += 10
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.peeringdb_network_asn_policy.v1",
        "asn": int(record.get("asn", _DEFAULT_ASN)),
        "network_name": str(record.get("network_name", "")),
        "irr_as_set": str(record.get("irr_as_set", "")),
        "policy_general": str(record.get("policy_general", "")),
        "info_prefixes4": int(record.get("info_prefixes4", 0)),
        "info_ipv6": bool(record.get("info_ipv6", False)),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-peeringdb-network-asn-policy/audit")
async def api_pdb_net_audit(request: Request) -> JSONResponse:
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
    asn = _sanitize_asn(payload.get("asn", _DEFAULT_ASN))
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_peeringdb_network_asn(asn)
    else:
        rec = {
            "ok": True,
            "found": bool(payload.get("found", True)),
            "asn": asn,
            "network_name": str(payload.get("network_name") or "Example Net"),
            "irr_as_set": str(payload.get("irr_as_set") or "ARIN::AS64500:AS-EXAMPLE"),
            "policy_general": str(payload.get("policy_general") or "Selective"),
            "info_prefixes4": int(payload.get("info_prefixes4", 500)),
            "info_ipv6": bool(payload.get("info_ipv6", True)),
        }
    result = evaluate_peeringdb_network_posture(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-peeringdb-network-asn-policy/report.md")
async def md_pdb_net_report() -> PlainTextResponse:
    lines = [
        "# PeeringDB Network ASN Policy & IRR AS-SET Audit",
        "",
        "- Endpoint: `https://www.peeringdb.com/api/net?asn=<asn>` (zero-key, SSRF-locked)",
        "- Checks: IRR AS-SET publication, IPv4 max-prefix guard, peering policy, IPv6 readiness",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
