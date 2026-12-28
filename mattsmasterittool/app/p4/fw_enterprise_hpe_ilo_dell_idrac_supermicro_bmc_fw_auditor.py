"""Firewall Enterprise Auditor FWV218D: HPE iLO / Dell iDRAC / Supermicro BMC-IPMI Out-of-Band Server Mgmt FW Auditor."""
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
    """Evaluate HPE iLO / Dell iDRAC / Supermicro BMC-IPMI Out-of-Band Server Mgmt FW Auditor firewall posture."""
    vendor = str(payload.get("vendor") or "dell-idrac").strip()
    zone = str(payload.get("zone") or "infra-enclave").strip()
    findings: list[dict[str, Any]] = []
    score = 100

    if payload.get("bmc_dedicated_oob_vrf", True) is False:
        score -= 30
        findings.append({"id": "FWV218D-01", "severity": "high", "title": "iLO/iDRAC/BMC interfaces are reachable from production or untrusted subnets", "remediation": "Place all BMC/iLO/iDRAC ports in a dedicated OOB management VRF accessible only via PAM jump hosts."})
    if payload.get("ipmi_udp623_blocked_redfish_only", True) is False:
        score -= 25
        findings.append({"id": "FWV218D-02", "severity": "high", "title": "Legacy IPMI v2.0 RMCP+ (UDP/623) is exposed instead of Redfish HTTPS", "remediation": "Block UDP/623 at the OOB firewall and standardize on Redfish API over TLS 1.2+/1.3."})
    if payload.get("virtual_media_kvm_restricted", True) is False:
        score -= 20
        findings.append({"id": "FWV218D-03", "severity": "high", "title": "BMC Virtual Media / HTML5 KVM ports are open beyond jump-host IPs", "remediation": "Restrict virtual-media and KVM console ports strictly to privileged admin jump hosts."})
    if payload.get("bmc_pki_cert_and_ad_mfa", True) is False:
        score -= 15
        findings.append({"id": "FWV218D-04", "severity": "medium", "title": "BMC uses default self-signed certificate or local shared root credentials", "remediation": "Enroll enterprise PKI certs on BMCs and enforce AD/LDAPS or SSO authentication."})
    if payload.get("bmc_egress_internet_blocked", True) is False:
        score -= 10
        findings.append({"id": "FWV218D-05", "severity": "low", "title": "OOB BMC subnet has unrestricted outbound internet access", "remediation": "Deny all direct internet egress from BMC VLANs; proxy firmware updates internally."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.oob_bmc_ilo_idrac_ipmi.v1",
        "vendor": vendor,
        "zone": zone,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-hpe-ilo-dell-idrac-supermicro-bmc/audit")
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


@router.get("/network/fw-hpe-ilo-dell-idrac-supermicro-bmc/report.md")
async def md_report():
    res = audit_posture({})
    lines = [
        "# HPE iLO / Dell iDRAC / Supermicro BMC-IPMI Out-of-Band Server Mgmt FW Auditor (FWV218D)",
        f"- Vendor: {res['vendor']} | Zone: {res['zone']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
