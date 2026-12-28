"""Enterprise Cisco UCS Manager / HPE OneView / Dell OpenManage Chassis-Mgmt FW Auditor (FWV226D).

Audits firewall segmentation and protocol hardening for converged-infrastructure
hardware-management controllers (Cisco UCS Manager, HPE OneView, Dell OpenManage Enterprise):
- Redfish HTTPS-only enforcement with legacy IPMI UDP/623 and cleartext HTTP/80 blocked
- Dedicated out-of-band hardware-management VLAN isolation from workload/user networks
- Signed firmware-repository egress pinning (zero broad internet access)
- Encrypted KVM/vMedia TLS enforcement and PAM jump-host-only admin access
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("platform", "Chassis manager (cisco_ucs, hpe_oneview, dell_openmanage)", "text"),
    ("ipmi_udp623_blocked", "Whether legacy IPMI UDP/623 and HTTP/80 are blocked", "bool"),
    ("oob_vlan_isolated", "Whether chassis management sits on isolated OOB VLAN", "bool"),
    ("firmware_repo_pinned", "Whether firmware-catalog egress is pinned to internal/signed repo", "bool"),
    ("kvm_vmedia_tls_only", "Whether remote KVM and virtual-media enforce TLS 1.2+", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_chassis_mgmt(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("platform") or "cisco_ucs").strip().lower()
    ipmi_udp623_blocked = bool(payload.get("ipmi_udp623_blocked", False))
    oob_vlan_isolated = bool(payload.get("oob_vlan_isolated", False))
    firmware_repo_pinned = bool(payload.get("firmware_repo_pinned", False))
    kvm_vmedia_tls_only = bool(payload.get("kvm_vmedia_tls_only", False))
    pam_bastion_only = bool(payload.get("pam_bastion_only", False))

    findings: list[dict[str, Any]] = []
    if not ipmi_udp623_blocked:
        findings.append({
            "id": "FWV226D-001",
            "severity": "critical",
            "title": "Legacy IPMI UDP/623 or cleartext HTTP/80 permitted to chassis manager",
            "detail": f"Block IPMI UDP/623 and HTTP/80 on OOB firewall for {platform}; enforce Redfish HTTPS/443.",
        })
    if not oob_vlan_isolated:
        findings.append({
            "id": "FWV226D-002",
            "severity": "critical",
            "title": "Chassis-management controller reachable from workload or user VLANs",
            "detail": f"Isolate {platform} and blade BMC interfaces onto dedicated air-gapped OOB hardware VLAN.",
        })
    if not firmware_repo_pinned:
        findings.append({
            "id": "FWV226D-003",
            "severity": "high",
            "title": "Chassis manager permits broad internet egress for firmware updates",
            "detail": "Stage signed firmware bundles on an internal repository and block direct OOB internet egress.",
        })
    if not kvm_vmedia_tls_only:
        findings.append({
            "id": "FWV226D-004",
            "severity": "high",
            "title": "Remote KVM or virtual-media ISO mounting lacks TLS encryption",
            "detail": "Require TLS-encrypted HTML5 KVM and block cleartext vMedia/CIFS ISO mounts across zones.",
        })
    if not pam_bastion_only:
        findings.append({
            "id": "FWV226D-005",
            "severity": "medium",
            "title": "Hardware-admin console access bypasses PAM jump host",
            "detail": "Restrict chassis-manager HTTPS/SSH strictly to MFA-enforced PAM bastion CIDR.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.ucs_oneview_openmanage_chassis_mgmt.v1",
        "platform": platform,
        "ipmi_udp623_blocked": ipmi_udp623_blocked,
        "oob_vlan_isolated": oob_vlan_isolated,
        "firmware_repo_pinned": firmware_repo_pinned,
        "kvm_vmedia_tls_only": kvm_vmedia_tls_only,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/ucs-oneview-openmanage-chassis-mgmt/audit")
async def api_audit_chassis_mgmt(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_chassis_mgmt(payload))


@router.get("/network/ucs-oneview-openmanage-chassis-mgmt/report.md")
async def md_report_chassis_mgmt(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_chassis_mgmt({"platform": "cisco_ucs", "ipmi_udp623_blocked": True, "oob_vlan_isolated": True, "firmware_repo_pinned": True, "kvm_vmedia_tls_only": True, "pam_bastion_only": True})
    lines = [
        "# Converged-Infrastructure Chassis-Management Firewall Audit Report",
        f"- Platform: `{res['platform']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
