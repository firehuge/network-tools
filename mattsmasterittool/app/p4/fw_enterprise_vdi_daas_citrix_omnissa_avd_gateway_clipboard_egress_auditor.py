"""Enterprise VDI / DaaS Gateway (Citrix / Omnissa / AVD) Egress & Clipboard-DLP Auditor.

Evaluates VDI/DaaS edge gateways and desktop pools for TLS 1.3 gateway-only +
IdP MFA access (zero direct RDP/ICA internet ports), strict clipboard/USB/drive
redirection & screen-watermark DLP controls, stateful microsegmentation from
management/DC/OT subnets, <=48h CISA KEV edge-gateway patching, and SIEM alerts.
Aligned with NIST SP 800-46 Rev 2, CISA KEV BOD 22-01 & Zero Trust VDI.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_VDI_DAAS = [
    ("vdi_gateway_pool", "Enterprise VDI / DaaS edge gateway or desktop pool name", "text"),
    ("vdi_platform", "VDI Stack (Citrix NetScaler/CVAD, Omnissa Horizon UAG, Azure AVD, AWS WorkSpaces)", "text"),
    ("tls13_mfa_no_direct_rdp", "External access mediated strictly via TLS 1.3 gateway + IdP MFA (zero direct RDP/ICA)", "bool"),
    ("clipboard_usb_drive_dlp_locked", "Clipboard copy-out, USB passthrough & local drive mapping blocked on contractor/sensitive pools", "bool"),
    ("vdi_vlan_microsegmented", "VDI subnets microsegmented from mgmt, AD Domain Controllers & OT networks via stateful FW", "bool"),
    ("edge_gateway_kev_patched_48h", "Edge VDI appliances (NetScaler/UAG) patched within 48h of CISA KEV advisories", "bool"),
    ("vdi_session_exfil_alerts_siem", "VDI brute-force logins, impossible-travel sessions & DLP overrides alert SOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified VDI / DaaS gateway, microsegmentation & clipboard-DLP findings", "text"),
]

_DEMO_VDI = [
    {
        "vdi_gateway_pool": "prod-avd-contractor-zt-vdi-pool",
        "vdi_platform": "Azure AVD + Conditional Access FIDO2 (Clipboard/USB Blocked + NGFW Microseg)",
        "tls13_mfa_no_direct_rdp": True,
        "clipboard_usb_drive_dlp_locked": True,
        "vdi_vlan_microsegmented": True,
        "edge_gateway_kev_patched_48h": True,
        "vdi_session_exfil_alerts_siem": True,
    },
    {
        "vdi_gateway_pool": "legacy-unpatched-vdi-gw-open-usb",
        "vdi_platform": "Unpatched VDI Edge Appliance (Open Drive Mapping / Flat Access to Mgmt VLAN)",
        "tls13_mfa_no_direct_rdp": False,
        "clipboard_usb_drive_dlp_locked": False,
        "vdi_vlan_microsegmented": False,
        "edge_gateway_kev_patched_48h": False,
        "vdi_session_exfil_alerts_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_vdi_daas_gateway_dlp(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_VDI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("edge_gateway_kev_patched_48h", False):
            risk += 30
            notes.append("Unpatched edge VDI gateway (NetScaler/Horizon) is prime target for zero-day RCE/ransomware")
        if not item.get("tls13_mfa_no_direct_rdp", False):
            risk += 25
            notes.append("Missing IdP MFA or exposed direct RDP/ICA ports invites credential-stuffing compromise")
        if not item.get("vdi_vlan_microsegmented", False):
            risk += 20
            notes.append("Flat VDI subnet allows compromised contractor desktop to scan mgmt/DC/OT planes")
        if not item.get("clipboard_usb_drive_dlp_locked", False):
            risk += 15
            notes.append("Unrestricted clipboard/USB/drive redirection allows trivial sensitive data exfiltration")
        if not item.get("vdi_session_exfil_alerts_siem", False):
            risk += 10
            notes.append("VDI gateway auth anomalies and session policy events not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "vdi_gateway_pool": str(item.get("vdi_gateway_pool", "unknown")),
            "vdi_platform": str(item.get("vdi_platform", "unknown")),
            "tls13_mfa_no_direct_rdp": bool(item.get("tls13_mfa_no_direct_rdp", False)),
            "clipboard_usb_drive_dlp_locked": bool(item.get("clipboard_usb_drive_dlp_locked", False)),
            "vdi_vlan_microsegmented": bool(item.get("vdi_vlan_microsegmented", False)),
            "edge_gateway_kev_patched_48h": bool(item.get("edge_gateway_kev_patched_48h", False)),
            "vdi_session_exfil_alerts_siem": bool(item.get("vdi_session_exfil_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_vdi_daas_citrix_omnissa_avd_gateway_clipboard_egress_auditor",
        "standards": ["NIST SP 800-46 Rev 2", "CISA BOD 22-01 (Edge KEV Patching)"],
        "total_pools": len(results),
        "critical_pools": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise VDI / DaaS Gateway (Citrix / Omnissa / AVD) Egress & Clipboard-DLP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **VDI Pools Audited:** {report['total_pools']} ({report['critical_pools']} critical)",
        "",
        "| VDI Pool | Platform | TLS1.3+MFA | Clip/USB DLP | Microseg | KEV <=48h | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['vdi_gateway_pool']} | {r['vdi_platform']} | "
            f"{'Yes' if r['tls13_mfa_no_direct_rdp'] else 'No'} | "
            f"{'Yes' if r['clipboard_usb_drive_dlp_locked'] else 'No'} | "
            f"{'Yes' if r['vdi_vlan_microsegmented'] else 'No'} | "
            f"{'Yes' if r['edge_gateway_kev_patched_48h'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/vdi-daas-gateway-egress-dlp/audit")
async def api_audit_vdi_daas(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_vdi_daas_gateway_dlp(body.get("items"))


@router.post("/network/vdi-daas-gateway-egress-dlp.md", response_class=PlainTextResponse)
async def md_audit_vdi_daas(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_vdi_daas_gateway_dlp(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
