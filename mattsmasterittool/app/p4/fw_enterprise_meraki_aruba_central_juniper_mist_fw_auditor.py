"""Firewall Enterprise Auditor FWV220C: Cisco Meraki / HPE Aruba Central / Juniper Mist Cloud SD-Branch FW Auditor."""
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
    """Evaluate Cisco Meraki / HPE Aruba Central / Juniper Mist Cloud SD-Branch FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "cisco-meraki").strip()
    zone = str(payload.get("zone") or "branch-cloud-edge").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("guest_corp_vlan_l3_isolated", True) is False:
        score -= 30
        findings.append({"id": "FWV220C-01", "severity": "high", "title": "Guest/BYOD Wi-Fi SSIDs can route to RFC 1918 corporate LAN subnets", "remediation": "Enforce L3 firewall deny rules blocking guest/IoT VLANs from all RFC 1918 corporate prefixes."})
    if payload.get("cloud_dashboard_sso_mfa_ip_acl", True) is False:
        score -= 25
        findings.append({"id": "FWV220C-02", "severity": "high", "title": "Cloud controller dashboard lacks SAML MFA or admin source-IP allowlist", "remediation": "Enforce SAML SSO + MFA and restrict dashboard/API access to corporate egress CIDRs."})
    if payload.get("autovpn_ipsec_ikev2_aes256", True) is False:
        score -= 20
        findings.append({"id": "FWV220C-03", "severity": "high", "title": "SD-Branch AutoVPN/overlay tunnels allow legacy IKEv1 or AES-128/SHA-1", "remediation": "Enforce IKEv2 with AES-256-GCM across all SD-Branch hub-and-spoke tunnels."})
    if payload.get("local_status_page_disabled", True) is False:
        score -= 15
        findings.append({"id": "FWV220C-04", "severity": "medium", "title": "Unauthenticated local device status/config page is reachable from client VLANs", "remediation": "Disable or password-restrict local status pages and isolate management VLANs."})
    if payload.get("rogue_ap_and_dot1x_enforced", True) is False:
        score -= 10
        findings.append({"id": "FWV220C-05", "severity": "low", "title": "Corporate SSIDs lack WPA3-Enterprise 802.1X RADIUS or rogue-AP containment alerts", "remediation": "Enforce WPA3-Enterprise/802.1X with RadSec/TLS and alert on rogue APs."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.meraki_aruba_mist_sdbranch.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-meraki-aruba-central-juniper-mist/audit")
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


@router.get("/network/fw-meraki-aruba-central-juniper-mist/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Cisco Meraki / HPE Aruba Central / Juniper Mist Cloud SD-Branch FW Auditor (FWV220C)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
