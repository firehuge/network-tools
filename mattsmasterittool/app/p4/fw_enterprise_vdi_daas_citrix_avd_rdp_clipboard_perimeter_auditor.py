"""Enterprise VDI / DaaS (Citrix / Horizon / Azure AVD) Network & Exfil Auditor.

Evaluates virtual desktop pools for MFA-gated gateway-only ingress (zero direct
RDP/HDX/Blast), restricted outbound internet egress via SWG, blocked clipboard/
USB/drive redirection, isolation from Tier-0 admin VLANs, and SIEM telemetry.
Aligned with NIST SP 800-53 SC-7 / AC-17 and CISA Remote Access Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_VDI_NET = [
    ("vdi_pool", "Enterprise VDI / DaaS host pool or broker zone", "text"),
    ("vdi_platform", "Platform (Citrix DaaS, Azure AVD, Omnissa Horizon, AWS WorkSpaces)", "text"),
    ("gateway_mfa_only_ingress", "Ingress strictly via MFA-protected VDI Gateway; zero direct RDP/HDX", "bool"),
    ("vdi_egress_swg_locked", "VDI host-pool internet egress forced through DLP/SWG allowlist", "bool"),
    ("clipboard_usb_drive_blocked", "Clipboard, USB, local-drive and print redirection disabled for sensitive pools", "bool"),
    ("tier0_admin_vlan_isolated", "VDI user subnets firewalled off from Tier-0 AD/DC and OOB management", "bool"),
    ("vdi_session_logs_siem", "Gateway auth, session launch and egress blocks streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified VDI / DaaS network & exfil findings", "text"),
]

_DEMO_VDI = [
    {
        "vdi_pool": "prod-avd-contractor-enclave",
        "vdi_platform": "Azure Virtual Desktop + Entra MFA",
        "gateway_mfa_only_ingress": True,
        "vdi_egress_swg_locked": True,
        "clipboard_usb_drive_blocked": True,
        "tier0_admin_vlan_isolated": True,
        "vdi_session_logs_siem": True,
    },
    {
        "vdi_pool": "legacy-rds-direct-3389-pool",
        "vdi_platform": "Exposed Windows RDS Farm",
        "gateway_mfa_only_ingress": False,
        "vdi_egress_swg_locked": False,
        "clipboard_usb_drive_blocked": False,
        "tier0_admin_vlan_isolated": False,
        "vdi_session_logs_siem": False,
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


def audit_vdi_daas_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_VDI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("gateway_mfa_only_ingress", False):
            risk += 30
            notes.append("VDI session hosts accept direct RDP/HDX without MFA-gated gateway")
        if not item.get("vdi_egress_swg_locked", False):
            risk += 20
            notes.append("VDI pool has unrestricted direct internet egress bypassing DLP/SWG")
        if not item.get("clipboard_usb_drive_blocked", False):
            risk += 20
            notes.append("Clipboard, local-drive or USB redirection enables data exfiltration")
        if not item.get("tier0_admin_vlan_isolated", False):
            risk += 15
            notes.append("VDI user subnet can reach Tier-0 management or OOB interfaces")
        if not item.get("vdi_session_logs_siem", False):
            risk += 15
            notes.append("VDI gateway auth and session logs not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "vdi_pool": str(item.get("vdi_pool", "unknown")),
            "vdi_platform": str(item.get("vdi_platform", "unknown")),
            "gateway_mfa_only_ingress": bool(item.get("gateway_mfa_only_ingress", False)),
            "vdi_egress_swg_locked": bool(item.get("vdi_egress_swg_locked", False)),
            "clipboard_usb_drive_blocked": bool(item.get("clipboard_usb_drive_blocked", False)),
            "tier0_admin_vlan_isolated": bool(item.get("tier0_admin_vlan_isolated", False)),
            "vdi_session_logs_siem": bool(item.get("vdi_session_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_vdi_daas_citrix_avd_rdp_clipboard_perimeter_auditor",
        "standards": ["NIST SP 800-53 SC-7 / AC-17", "CISA Remote Access Hardening"],
        "total_pools": len(results),
        "critical_pools": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise VDI / DaaS (Citrix / Horizon / AVD) Network & Exfil Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **VDI Pools Audited:** {report['total_pools']} ({report['critical_pools']} critical)",
        "",
        "| VDI Pool | Platform | MFA GW | SWG Egress | No Clip/USB | Tier-0 Iso | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['vdi_pool']} | {r['vdi_platform']} | "
            f"{'Yes' if r['gateway_mfa_only_ingress'] else 'No'} | "
            f"{'Yes' if r['vdi_egress_swg_locked'] else 'No'} | "
            f"{'Yes' if r['clipboard_usb_drive_blocked'] else 'No'} | "
            f"{'Yes' if r['tier0_admin_vlan_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/vdi-daas-citrix-avd-perimeter/audit")
async def api_audit_vdi_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_vdi_daas_perimeter(body.get("items"))


@router.post("/network/vdi-daas-citrix-avd-perimeter.md", response_class=PlainTextResponse)
async def md_audit_vdi_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_vdi_daas_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
