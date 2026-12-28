"""Firewall Enterprise Auditor FWV220B: Check Point Quantum / SonicWall NSa / WatchGuard Firebox Branch NGFW Auditor."""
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
    """Evaluate Check Point Quantum / SonicWall NSa / WatchGuard Firebox Branch NGFW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "checkpoint-quantum").strip()
    zone = str(payload.get("zone") or "branch-cloud-edge").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("wan_mgmt_https_ssh_disabled", True) is False:
        score -= 30
        findings.append({"id": "FWV220B-01", "severity": "high", "title": "NGFW exposes Gaia/SonicOS/Fireware management HTTPS or SSH on WAN interface", "remediation": "Disable WAN management services and require OOB or VPN-tunneled admin access."})
    if payload.get("sic_or_central_mgmt_tls_pinned", True) is False:
        score -= 25
        findings.append({"id": "FWV220B-02", "severity": "high", "title": "Gateway-to-SmartConsole/NSM/Dimension management link lacks cert-pinned TLS/SIC", "remediation": "Enforce certificate-pinned SIC/TLS management channels restricted to central manager IPs."})
    if payload.get("ips_antibot_prevent_mode", True) is False:
        score -= 20
        findings.append({"id": "FWV220B-03", "severity": "high", "title": "NGFW IPS and Anti-Bot blades are in detect-only mode on perimeter rules", "remediation": "Switch validated high-confidence IPS and Anti-Bot profiles to prevent/block mode."})
    if payload.get("ssl_vpn_mfa_and_cve_patched", True) is False:
        score -= 15
        findings.append({"id": "FWV220B-04", "severity": "medium", "title": "SSL-VPN portal lacks MFA enforcement or runs unpatched firmware", "remediation": "Require SAML/RADIUS MFA on SSL-VPN portals and track vendor security advisories."})
    if payload.get("implicit_cleanup_drop_logged", True) is False:
        score -= 10
        findings.append({"id": "FWV220B-05", "severity": "low", "title": "Implicit cleanup/default-deny rule does not log dropped traffic to SIEM", "remediation": "Enable explicit cleanup-drop logging to central log server/SIEM."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.checkpoint_sonicwall_watchguard_ngfw.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-checkpoint-sonicwall-watchguard-ngfw/audit")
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


@router.get("/network/fw-checkpoint-sonicwall-watchguard-ngfw/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# Check Point Quantum / SonicWall NSa / WatchGuard Firebox Branch NGFW Auditor (FWV220B)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
