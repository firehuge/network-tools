"""Firewall Enterprise Auditor FWV217C: Recorded Future / Anomali / ThreatConnect TIP EDL-Sync FW Auditor."""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS = [
    ("vendor", "Platform vendor", "text"),
    ("zone", "Security zone", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("finding_count", "Number of findings", "int"),
    ("findings", "Audit findings", "list"),
]


def audit_posture(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate Recorded Future / Anomali / ThreatConnect TIP EDL-Sync FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "recorded-future").strip()
    zone = str(payload.get("zone") or "perimeter-edge").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("edl_https_cert_validated", True) is False:
        score -= 30
        findings.append({"id": "FWV217C-01", "severity": "high", "title": "Firewall External Dynamic List (EDL) feed from TIP uses HTTP or skips TLS cert verification", "remediation": "Serve TIP EDLs strictly over HTTPS with pinned CA certificate verification on firewalls."})
    if payload.get("edl_auth_and_ip_restricted", True) is False:
        score -= 25
        findings.append({"id": "FWV217C-02", "severity": "high", "title": "Internal TIP EDL server is accessible without client auth or source-IP ACLs", "remediation": "Restrict EDL endpoints to firewall management IPs with HTTP basic/mTLS authentication."})
    if payload.get("safelist_guardrail_enforced", True) is False:
        score -= 20
        findings.append({"id": "FWV217C-03", "severity": "high", "title": "Automated TIP blocklist lacks RFC 1918 / internal-ASN / DNS safelist guardrails", "remediation": "Enforce mandatory safelisting of internal CIDRs, DNS resolvers, and partner gateways before EDL publish."})
    if payload.get("tip_cloud_egress_proxy_gated", True) is False:
        score -= 15
        findings.append({"id": "FWV217C-04", "severity": "medium", "title": "TIP TAXII/API feed ingestion bypasses authenticated DMZ egress proxy", "remediation": "Route TIP TAXII 2.1 and vendor API pulls through an allowlisted DMZ proxy."})
    if payload.get("indicator_ttl_aging_enabled", True) is False:
        score -= 10
        findings.append({"id": "FWV217C-05", "severity": "low", "title": "Stale IOCs never expire from firewall EDLs causing capacity exhaustion", "remediation": "Enforce confidence thresholds and TTL expiration on firewall-bound EDL feeds."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.tip_edl_indicator_sync.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-recorded-future-anomali-threatconnect-tip/audit")
async def api_audit(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_posture(payload))


@router.get("/network/fw-recorded-future-anomali-threatconnect-tip/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Recorded Future / Anomali / ThreatConnect TIP EDL-Sync FW Auditor (FWV217C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
