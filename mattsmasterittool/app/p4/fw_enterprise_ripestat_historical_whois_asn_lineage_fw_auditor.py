"""Live RIPE Stat historical-whois ASN Registration Lineage FW Auditor (FWV230A).

Queries RIPE NCC's zero-key RIPE Stat ``historical-whois`` API
(``https://stat.ripe.net/data/historical-whois/data.json?resource=AS<num>``)
and audits ASN ownership lineage, historical revision stability, and unexpected
transfer/churn indicators for firewall peer and BGP-allowlist vetting.
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

_ASN_RE = re.compile(r"^(?:AS)?([1-9][0-9]{0,9})$", re.IGNORECASE)

OUTPUT_COLUMNS = [
    ("asn", "Normalized Autonomous System Number (AS...)", "text"),
    ("object_count", "Historical WHOIS objects returned", "int"),
    ("num_versions", "Number of historical WHOIS versions", "int"),
    ("excessive_churn", "True when version churn exceeds stability threshold", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _normalize_asn(raw: Any) -> str:
    m = _ASN_RE.match(str(raw or "").strip())
    if not m:
        raise ValueError("invalid ASN")
    num = int(m.group(1))
    if num > 4294967295:
        raise ValueError("ASN out of 32-bit range")
    return f"AS{num}"


def fetch_ripestat_historical_whois(asn: Any, timeout: float = 10.0) -> dict[str, Any]:
    """Fetch live historical WHOIS lineage for an ASN from RIPE Stat (zero-key)."""
    norm = _normalize_asn(asn)
    qs = urllib.parse.urlencode({"resource": norm})
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request("GET", f"/data/historical-whois/data.json?{qs}", headers={"User-Agent": "MMIT-FW-Auditor/1.0"})
        resp = conn.getresponse()
        body = resp.read(524288)
        if resp.status != 200:
            raise RuntimeError(f"ripestat status {resp.status}")
        data = json.loads(body.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    d = data.get("data") or {}
    return {
        "asn": norm,
        "status": str(data.get("status", "")),
        "object_count": len(d.get("objects") or []),
        "num_versions": int(d.get("num_versions", 0)),
    }


def _evaluate_historical_whois(payload: dict[str, Any]) -> dict[str, Any]:
    norm = _normalize_asn(payload.get("asn") or "AS64496")
    max_versions = int(payload.get("max_versions_threshold", 200))
    if payload.get("live_fetch"):
        fetched = fetch_ripestat_historical_whois(norm)
        api_ok = fetched.get("status") == "ok"
        obj_cnt = int(fetched.get("object_count", 0))
        num_ver = int(fetched.get("num_versions", 0))
    else:
        api_ok = bool(payload.get("api_ok", True))
        obj_cnt = int(payload.get("object_count", 0))
        num_ver = int(payload.get("num_versions", 0))

    excessive = num_ver > max_versions
    findings: list[str] = []
    if not api_ok:
        findings.append("ripestat_historical_whois_unavailable")
    if obj_cnt == 0:
        findings.append("asn_historical_whois_object_missing")
    if num_ver == 0:
        findings.append("asn_registration_lineage_empty")
    if excessive:
        findings.append("asn_whois_excessive_ownership_churn")
    if bool(payload.get("unverified_recent_transfer", False)):
        findings.append("asn_unverified_recent_transfer_requires_peer_review")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "asn": norm,
        "object_count": obj_cnt,
        "num_versions": num_ver,
        "excessive_churn": excessive,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/ripestat-historical-whois-asn-lineage/audit")
async def api_audit_ripestat_histwhois(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    try:
        result = _evaluate_historical_whois(payload)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
