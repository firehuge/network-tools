"""Firewall Enterprise Auditor FWV217D: Riverbed SteelHead / HPE Silver Peak / Exinda WAN-Optimizer FW Auditor."""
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
    """Evaluate Riverbed SteelHead / HPE Silver Peak / Exinda WAN-Optimizer FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "riverbed-steelhead").strip()
    zone = str(payload.get("zone") or "perimeter-edge").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("wanopt_mgmt_oob_isolated", True) is False:
        score -= 30
        findings.append({"id": "FWV217D-01", "severity": "high", "title": "WAN-optimizer management plane is reachable from WAN or user VLANs", "remediation": "Isolate SteelHead/Silver Peak/Exinda management interfaces in dedicated OOB management VRF."})
    if payload.get("peering_tls_ipsec_encrypted", True) is False:
        score -= 25
        findings.append({"id": "FWV217D-02", "severity": "high", "title": "Branch-to-DC WAN-optimization peering tunnel lacks AES-GCM / TLS encryption", "remediation": "Enable encrypted peering (SSL/TLS or IPsec) between all WAN-optimization appliances."})
    if payload.get("ssl_peering_ca_hardened", True) is False:
        score -= 20
        findings.append({"id": "FWV217D-03", "severity": "high", "title": "WAN-optimizer SSL-acceleration proxy trusts default self-signed peering certs", "remediation": "Replace default peering certs with enterprise PKI-issued certificates and restrict trust stores."})
    if payload.get("wccp_pbr_redirect_authenticated", True) is False:
        score -= 15
        findings.append({"id": "FWV217D-04", "severity": "medium", "title": "WCCP/PBR interception between router and WAN-optimizer lacks authentication", "remediation": "Enable WCCP MD5/HMAC authentication and strict ACLs so rogue devices cannot hijack WAN traffic."})
    if payload.get("fail_to_wire_bypass_tested", True) is False:
        score -= 10
        findings.append({"id": "FWV217D-05", "severity": "low", "title": "Hardware fail-to-wire bypass NIC health is unmonitored", "remediation": "Monitor inline bypass NIC status via SNMPv3/syslog and validate fail-to-wire behavior."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.wan_optimizer_inline_intercept.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-riverbed-silverpeak-exinda-wanopt/audit")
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


@router.get("/network/fw-riverbed-silverpeak-exinda-wanopt/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Riverbed SteelHead / HPE Silver Peak / Exinda WAN-Optimizer FW Auditor (FWV217D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
