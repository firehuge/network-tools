"""Live Zero-Key IANA RDAP IPv4 Bootstrap RIR Delegation & HTTPS FW Auditor (FWV209A)."""
from __future__ import annotations

import http.client
import json
import sqlite3
import time
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_IANA_HOST = "data.iana.org"
_MAX_IANA_BYTES = 262144
_DEFAULT_FIRST_OCTET = 1

TABLE = "fw_enterprise_iana_rdap_ipv4_bootstrap_rir_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("first_octet", "Audited IPv4 /8 first octet", "int"),
    ("rir_rdap_url", "Authoritative RIR RDAP HTTPS base URL", "text"),
    ("service_count", "Total RIR service groups in IANA bootstrap", "int"),
    ("https_only", "Whether all matched RDAP endpoints enforce HTTPS", "bool"),
    ("publication", "IANA bootstrap publication timestamp", "text"),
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
            first_octet INTEGER NOT NULL DEFAULT 1,
            rir_rdap_url TEXT NOT NULL DEFAULT '',
            service_count INTEGER NOT NULL DEFAULT 0,
            https_only INTEGER NOT NULL DEFAULT 1,
            publication TEXT NOT NULL DEFAULT '',
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _sanitize_octet(raw: Any) -> int:
    val = int(raw if raw is not None else _DEFAULT_FIRST_OCTET)
    if val < 0 or val > 255:
        raise ValueError("IPv4 /8 first octet must be 0..255")
    return val


def fetch_iana_rdap_ipv4_bootstrap(first_octet: int = _DEFAULT_FIRST_OCTET, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live IANA RDAP IPv4 bootstrap JSON (zero-key, SSRF-locked, bounded)."""
    oct_val = _sanitize_octet(first_octet)
    prefix_key = f"{oct_val}.0.0.0/8"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_IANA_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            "/rdap/ipv4.json",
            headers={
                "User-Agent": "MMIT-IANA-RDAP/1.0",
                "Accept": "application/json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_IANA_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "first_octet": oct_val,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    services = data.get("services") or []
    matched_urls: List[str] = []
    for entry in services:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        prefixes, urls = entry[0], entry[1]
        if prefix_key in prefixes:
            matched_urls = [str(u) for u in urls if isinstance(u, str)]
            break
    https_urls = [u for u in matched_urls if u.startswith("https://")]
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "first_octet": oct_val,
        "service_count": len(services),
        "publication": str(data.get("publication") or ""),
        "rir_rdap_url": https_urls[0] if https_urls else (matched_urls[0] if matched_urls else ""),
        "https_only": bool(https_urls) and all(u.startswith("https://") for u in matched_urls),
    }


def evaluate_iana_rdap_bootstrap_posture(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score RIR RDAP delegation resolution and HTTPS-only endpoint hygiene."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "iana_rdap_bootstrap_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "IANA RDAP IPv4 bootstrap fetch failed"),
            }
        )
        risk += 50
    else:
        if int(record.get("service_count") or 0) < 5:
            findings.append(
                {
                    "code": "incomplete_rir_bootstrap_table",
                    "severity": "high",
                    "detail": "IANA RDAP IPv4 bootstrap returned fewer than 5 RIR service groups",
                }
            )
            risk += 35
        if not str(record.get("rir_rdap_url") or "").strip():
            findings.append(
                {
                    "code": "ipv4_block_unassigned_in_rdap",
                    "severity": "medium",
                    "detail": "Audited IPv4 /8 block has no authoritative RIR RDAP server in IANA bootstrap",
                }
            )
            risk += 25
        elif not record.get("https_only", False):
            findings.append(
                {
                    "code": "rdap_endpoint_non_https_present",
                    "severity": "low",
                    "detail": "Matched RIR RDAP bootstrap entry advertises a non-HTTPS URL alongside HTTPS",
                }
            )
            risk += 10
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.iana_rdap_ipv4_bootstrap.v1",
        "first_octet": int(record.get("first_octet", _DEFAULT_FIRST_OCTET)),
        "rir_rdap_url": str(record.get("rir_rdap_url", "")),
        "service_count": int(record.get("service_count", 0)),
        "https_only": bool(record.get("https_only", False)),
        "publication": str(record.get("publication", "")),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-iana-rdap-ipv4-bootstrap-rir/audit")
async def api_iana_rdap_audit(request: Request) -> JSONResponse:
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
    oct_val = _sanitize_octet(payload.get("first_octet", _DEFAULT_FIRST_OCTET))
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_iana_rdap_ipv4_bootstrap(oct_val)
    else:
        rec = {
            "ok": True,
            "first_octet": oct_val,
            "service_count": int(payload.get("service_count", 5)),
            "publication": str(payload.get("publication") or "2019-06-07T19:00:02Z"),
            "rir_rdap_url": str(payload.get("rir_rdap_url") or "https://rdap.apnic.net/"),
            "https_only": bool(payload.get("https_only", True)),
        }
    result = evaluate_iana_rdap_bootstrap_posture(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-iana-rdap-ipv4-bootstrap-rir/report.md")
async def md_iana_rdap_report() -> PlainTextResponse:
    lines = [
        "# IANA RDAP IPv4 Bootstrap RIR Delegation Audit",
        "",
        "- Endpoint: `https://data.iana.org/rdap/ipv4.json` (zero-key, SSRF-locked)",
        "- Checks: 5 RIR service groups, authoritative /8 delegation, HTTPS-only enforcement",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
