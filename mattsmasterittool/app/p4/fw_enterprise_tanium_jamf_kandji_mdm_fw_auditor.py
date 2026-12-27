"""Firewall Enterprise Auditor FWV215B: Tanium / Jamf Pro / Kandji Endpoint Management & MDM Relay FW Auditor."""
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
    """Evaluate Tanium / Jamf Pro / Kandji Endpoint Management & MDM Relay FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "tanium-cloud").strip()
    zone = str(payload.get("zone") or "endpoint-security").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("zone_server_dmz_isolated", True) is False:
        score -= 30
        findings.append({"id": "FWV215B-01", "severity": "high", "title": "Tanium Zone Server or Jamf DMZ relay lacks strict DMZ-to-internal segmentation", "remediation": "Isolate Zone Server/DMZ relay and permit only TCP/17472 or HTTPS/443 back to core server."})
    if payload.get("apns_mdm_egress_scoped", True) is False:
        score -= 20
        findings.append({"id": "FWV215B-02", "severity": "high", "title": "MDM push-notification egress (Apple APNs/FCM) is overly broad", "remediation": "Scope outbound MDM push rules strictly to Apple 17.0.0.0/8 TCP/2197 and 443 or vendor FQDNs."})
    if payload.get("linear_chain_peer_restricted", True) is False:
        score -= 20
        findings.append({"id": "FWV215B-03", "severity": "medium", "title": "Endpoint peer-to-peer linear chain traffic crosses untrusted VLAN boundaries", "remediation": "Constrain Tanium linear-chain TCP/17472 peering within same-subnet/trust-zone boundaries."})
    if payload.get("admin_console_oob_mfa", True) is False:
        score -= 15
        findings.append({"id": "FWV215B-04", "severity": "medium", "title": "Endpoint management admin console is reachable outside OOB management zone", "remediation": "Restrict MDM/UEM admin console and API access to OOB management zone with MFA."})
    if payload.get("package_repo_tls_verified", True) is False:
        score -= 15
        findings.append({"id": "FWV215B-05", "severity": "medium", "title": "Software distribution package repository permits plaintext HTTP or unverified certs", "remediation": "Require TLS 1.2+/1.3 with signed package manifests for all MDM/UEM distribution points."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.tanium_jamf_kandji_mdm.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-tanium-jamf-kandji-mdm/audit")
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


@router.get("/network/fw-tanium-jamf-kandji-mdm/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Tanium / Jamf Pro / Kandji Endpoint Management & MDM Relay FW Auditor (FWV215B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
