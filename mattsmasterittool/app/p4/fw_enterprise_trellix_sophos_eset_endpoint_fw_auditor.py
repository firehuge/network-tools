"""Firewall Enterprise Auditor FWV219D: Trellix ePO / Sophos Central / ESET Protect Endpoint Mgmt Relay FW Auditor."""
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
    """Evaluate Trellix ePO / Sophos Central / ESET Protect Endpoint Mgmt Relay FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "trellix-epo").strip()
    zone = str(payload.get("zone") or "enterprise-ops").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("agent_handler_dmz_segmented", True) is False:
        score -= 30
        findings.append({"id": "FWV219D-01", "severity": "high", "title": "ePO Agent Handler or Sophos/ESET update relay lacks DMZ segmentation from core DB", "remediation": "Place external Agent Handlers in the DMZ and allow only SQL/TLS/443 back to core server."})
    if payload.get("console_port_8443_oob_only", True) is False:
        score -= 25
        findings.append({"id": "FWV219D-02", "severity": "high", "title": "Endpoint management console (TCP/8443/443) is reachable from general workstation VLANs", "remediation": "Restrict ePO/ESET management console ports strictly to security-admin OOB workstations."})
    if payload.get("agent_comms_tls_cert_pinned", True) is False:
        score -= 20
        findings.append({"id": "FWV219D-03", "severity": "high", "title": "Endpoint-to-handler wake-up/policy traffic uses unencrypted or unverified channels", "remediation": "Enforce TLS 1.2+/1.3 with pinned server certificates for all agent-to-handler communications."})
    if payload.get("dat_signature_mirror_proxied", True) is False:
        score -= 15
        findings.append({"id": "FWV219D-04", "severity": "medium", "title": "Endpoints pull signature updates directly from internet instead of internal mirror/proxy", "remediation": "Route signature and engine updates through an internal authenticated mirror or DMZ proxy."})
    if payload.get("syslog_siem_forward_tls", True) is False:
        score -= 10
        findings.append({"id": "FWV219D-05", "severity": "low", "title": "Endpoint threat events are not forwarded to SIEM over TLS", "remediation": "Configure TLS syslog or encrypted API forwarding of endpoint detections to SIEM."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.trellix_sophos_eset_endpoint_mgmt.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-trellix-sophos-eset-endpoint/audit")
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


@router.get("/network/fw-trellix-sophos-eset-endpoint/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Trellix ePO / Sophos Central / ESET Protect Endpoint Mgmt Relay FW Auditor (FWV219D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
