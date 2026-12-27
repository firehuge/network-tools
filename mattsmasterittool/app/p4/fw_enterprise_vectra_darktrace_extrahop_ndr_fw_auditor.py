"""Firewall Enterprise Auditor FWV215D: Vectra AI / Darktrace / ExtraHop NDR Sensor & Decryption-Feed FW Auditor."""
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
    """Evaluate Vectra AI / Darktrace / ExtraHop NDR Sensor & Decryption-Feed FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "vectra-ai").strip()
    zone = str(payload.get("zone") or "endpoint-security").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("sensor_capture_mgmt_separated", True) is False:
        score -= 30
        findings.append({"id": "FWV215D-01", "severity": "high", "title": "NDR packet-capture NICs share routing or VLAN with management interface", "remediation": "Physically and logically separate NDR capture NICs from OOB management interfaces."})
    if payload.get("brain_sensor_mtls_enforced", True) is False:
        score -= 20
        findings.append({"id": "FWV215D-02", "severity": "high", "title": "NDR sensor-to-brain metadata channel lacks encrypted mTLS transport", "remediation": "Require mTLS/TLS 1.3 between NDR sensors and central brain/console appliances."})
    if payload.get("autonomous_response_scoped", True) is False:
        score -= 20
        findings.append({"id": "FWV215D-03", "severity": "high", "title": "NDR automated firewall-block integration has unrestricted admin credentials", "remediation": "Scope NDR-to-firewall API credentials to dynamic address-group quarantine only (least privilege)."})
    if payload.get("tls_session_key_feed_isolated", True) is False:
        score -= 15
        findings.append({"id": "FWV215D-04", "severity": "medium", "title": "TLS session-key forwarding feed to NDR is unencrypted or crosses untrusted segments", "remediation": "Isolate TLS session-key feeds on dedicated encrypted management/mirror links."})
    if payload.get("siem_syslog_tls_only", True) is False:
        score -= 15
        findings.append({"id": "FWV215D-05", "severity": "medium", "title": "NDR alert forwarding to SIEM uses plaintext UDP/514 syslog", "remediation": "Enforce RFC 5425 TLS syslog (TCP/6514) or HTTPS webhook delivery to SIEM."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.ndr_sensor_decryption_feed.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-vectra-darktrace-extrahop-ndr/audit")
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


@router.get("/network/fw-vectra-darktrace-extrahop-ndr/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Vectra AI / Darktrace / ExtraHop NDR Sensor & Decryption-Feed FW Auditor (FWV215D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
