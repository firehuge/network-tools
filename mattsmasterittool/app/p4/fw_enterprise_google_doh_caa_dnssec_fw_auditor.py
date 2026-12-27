"""Live Zero-Key Google DoH CAA Certificate-Issuance & DNSSEC AD-Flag FW Auditor (FWV205A)."""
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

_DOH_HOST = "dns.google"
_MAX_DOH_BYTES = 65536
_DEFAULT_DOMAIN = "cloudflare.com"
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]$")

TABLE = "fw_enterprise_google_doh_caa_dnssec_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("domain_name", "Audited FQDN domain name", "text"),
    ("dns_status", "DNS RCODE status (0 = NOERROR)", "int"),
    ("dnssec_ad", "Whether DNSSEC Authenticated Data (AD) flag is set", "bool"),
    ("caa_record_count", "Number of published CAA records", "int"),
    ("has_iodef", "Whether a CAA iodef violation-reporting record exists", "bool"),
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
            domain_name TEXT NOT NULL DEFAULT '',
            dns_status INTEGER NOT NULL DEFAULT 0,
            dnssec_ad INTEGER NOT NULL DEFAULT 0,
            caa_record_count INTEGER NOT NULL DEFAULT 0,
            has_iodef INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _sanitize_domain(raw: str) -> str:
    dom = (raw or _DEFAULT_DOMAIN).strip().rstrip(".").lower()
    if not _DOMAIN_RE.match(dom) or ".." in dom:
        raise ValueError("Invalid domain name")
    return dom


def fetch_google_doh_caa(domain: str = _DEFAULT_DOMAIN, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live CAA and DNSSEC AD-flag via Google Public DoH (zero-key, SSRF-locked, bounded)."""
    dom = _sanitize_domain(domain)
    qs = urllib.parse.urlencode({"name": dom, "type": "CAA"})
    path = f"/resolve?{qs}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_DOH_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "MMIT-DoH-CAA/1.0"})
        resp = conn.getresponse()
        raw = resp.read(_MAX_DOH_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "domain_name": dom,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    answers = data.get("Answer") or []
    caa_records = [str(a.get("data") or "") for a in answers if int(a.get("type") or 0) == 257]
    has_iodef = any("iodef" in rec.lower() for rec in caa_records)
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "domain_name": dom,
        "dns_status": int(data.get("Status", -1)),
        "dnssec_ad": bool(data.get("AD", False)),
        "caa_record_count": len(caa_records),
        "has_iodef": has_iodef,
    }


def evaluate_doh_caa_dnssec_posture(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score CAA CA-issuance restrictions and DNSSEC AD-flag posture for edge TLS domains."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "google_doh_caa_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "Google DoH query failed"),
            }
        )
        risk += 50
    else:
        if int(record.get("dns_status", -1)) != 0:
            findings.append(
                {
                    "code": "dns_non_zero_rcode",
                    "severity": "high",
                    "detail": f"DNS RCODE {record.get('dns_status')} returned for CAA query",
                }
            )
            risk += 35
        if int(record.get("caa_record_count", 0)) == 0:
            findings.append(
                {
                    "code": "missing_caa_issuance_policy",
                    "severity": "high",
                    "detail": "Domain publishes zero CAA records; any public CA may issue certificates",
                }
            )
            risk += 35
        if not record.get("dnssec_ad"):
            findings.append(
                {
                    "code": "dnssec_ad_flag_not_validated",
                    "severity": "medium",
                    "detail": "DNSSEC Authenticated Data (AD) flag is false for domain",
                }
            )
            risk += 20
        if not record.get("has_iodef"):
            findings.append(
                {
                    "code": "caa_missing_iodef_reporting",
                    "severity": "low",
                    "detail": "No CAA iodef violation-reporting contact published",
                }
            )
            risk += 10
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.google_doh_caa_dnssec.v1",
        "domain_name": str(record.get("domain_name", _DEFAULT_DOMAIN)),
        "dns_status": int(record.get("dns_status", 0)),
        "dnssec_ad": bool(record.get("dnssec_ad", False)),
        "caa_record_count": int(record.get("caa_record_count", 0)),
        "has_iodef": bool(record.get("has_iodef", False)),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-google-doh-caa-dnssec/audit")
async def api_google_doh_caa_audit(request: Request) -> JSONResponse:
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
    domain = str(payload.get("domain_name") or _DEFAULT_DOMAIN)
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_google_doh_caa(domain)
    else:
        rec = {
            "ok": True,
            "domain_name": _sanitize_domain(domain),
            "dns_status": int(payload.get("dns_status", 0)),
            "dnssec_ad": bool(payload.get("dnssec_ad", True)),
            "caa_record_count": int(payload.get("caa_record_count", 2)),
            "has_iodef": bool(payload.get("has_iodef", True)),
        }
    result = evaluate_doh_caa_dnssec_posture(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-google-doh-caa-dnssec/report.md")
async def md_google_doh_caa_report() -> PlainTextResponse:
    lines = [
        "# Google DoH CAA Certificate-Issuance & DNSSEC AD-Flag Audit",
        "",
        "- Endpoint: `https://dns.google/resolve?name=<domain>&type=CAA` (zero-key, SSRF-locked)",
        "- Checks: DNS RCODE=0, CAA issuance restriction count, DNSSEC AD validation, CAA iodef reporting",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
