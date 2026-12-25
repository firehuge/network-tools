"""Enterprise SD-WAN Overlay VRF Segmentation, Local DIA & Control-Plane Cert Auditor.

Evaluates SD-WAN fabrics (Cisco Catalyst SD-WAN, Palo Alto Prisma SD-WAN,
Fortinet Secure SD-WAN, VMware VeloCloud) for end-to-end VRF isolation,
inspected local DIA breakout, automated control-plane X.509 cert rotation,
hardware-root ZTP onboarding, and SIEM SD-WAN telemetry.
Aligned with NIST SP 800-53 SC-7 / IA-3 and CISA Zero Trust Architecture.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SDWAN_VRF = [
    ("sdwan_fabric", "Enterprise SD-WAN fabric or regional branch cohort", "text"),
    ("sdwan_vendor", "Vendor (Cisco Catalyst SD-WAN, Prisma SD-WAN, Fortinet, VeloCloud)", "text"),
    ("end_to_end_vrf_isolated", "Corp, Guest, IoT and PCI/OT VRFs strictly isolated across overlay tunnels", "bool"),
    ("dia_breakout_inspected", "Local Direct Internet Access (DIA) routed through local NGFW or cloud SWG", "bool"),
    ("ctrl_plane_certs_auto_rotated", "Control-plane DTLS/TLS X.509 device certificates auto-rotated before expiry", "bool"),
    ("ztp_hardware_tpm_verified", "Zero-touch branch onboarding validates hardware TPM/serial allowlist", "bool"),
    ("sdwan_tunnels_policy_siem", "Overlay tunnel drops, DIA blocks and controller policy edits streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SD-WAN overlay VRF, DIA & control-plane findings", "text"),
]

_DEMO_SDWAN = [
    {
        "sdwan_fabric": "global-retail-fortinet-sdwan",
        "sdwan_vendor": "Fortinet Secure SD-WAN + Prisma Cloud SWG DIA",
        "end_to_end_vrf_isolated": True,
        "dia_breakout_inspected": True,
        "ctrl_plane_certs_auto_rotated": True,
        "ztp_hardware_tpm_verified": True,
        "sdwan_tunnels_policy_siem": True,
    },
    {
        "sdwan_fabric": "legacy-flat-branch-raw-dia",
        "sdwan_vendor": "Single-VRF SD-WAN (Uninspected Raw Local DIA)",
        "end_to_end_vrf_isolated": False,
        "dia_breakout_inspected": False,
        "ctrl_plane_certs_auto_rotated": False,
        "ztp_hardware_tpm_verified": False,
        "sdwan_tunnels_policy_siem": False,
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


def audit_sdwan_overlay_vrf_dia(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SDWAN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("end_to_end_vrf_isolated", False):
            risk += 25
            notes.append("Flat SD-WAN overlay allows guest/IoT branch VLANs to reach corp/PCI VRFs")
        if not item.get("dia_breakout_inspected", False):
            risk += 25
            notes.append("Local DIA internet breakout bypasses NGFW/SWG security inspection")
        if not item.get("ctrl_plane_certs_auto_rotated", False):
            risk += 20
            notes.append("SD-WAN control-plane certificates lack automated rotation (outage/MITM risk)")
        if not item.get("ztp_hardware_tpm_verified", False):
            risk += 15
            notes.append("Branch onboarding lacks hardware TPM/serial allowlist verification")
        if not item.get("sdwan_tunnels_policy_siem", False):
            risk += 15
            notes.append("SD-WAN controller edits and tunnel security drops not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sdwan_fabric": str(item.get("sdwan_fabric", "unknown")),
            "sdwan_vendor": str(item.get("sdwan_vendor", "unknown")),
            "end_to_end_vrf_isolated": bool(item.get("end_to_end_vrf_isolated", False)),
            "dia_breakout_inspected": bool(item.get("dia_breakout_inspected", False)),
            "ctrl_plane_certs_auto_rotated": bool(item.get("ctrl_plane_certs_auto_rotated", False)),
            "ztp_hardware_tpm_verified": bool(item.get("ztp_hardware_tpm_verified", False)),
            "sdwan_tunnels_policy_siem": bool(item.get("sdwan_tunnels_policy_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_sdwan_overlay_segmentation_dia_breakout_auditor",
        "standards": ["NIST SP 800-53 SC-7/IA-3", "CISA Zero Trust Architecture"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SD-WAN Overlay VRF Segmentation, Local DIA & Control-Plane Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SD-WAN Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Fabric | Vendor | VRF Iso | DIA Insp | Auto Cert | TPM ZTP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sdwan_fabric']} | {r['sdwan_vendor']} | "
            f"{'Yes' if r['end_to_end_vrf_isolated'] else 'No'} | "
            f"{'Yes' if r['dia_breakout_inspected'] else 'No'} | "
            f"{'Yes' if r['ctrl_plane_certs_auto_rotated'] else 'No'} | "
            f"{'Yes' if r['ztp_hardware_tpm_verified'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sdwan-overlay-vrf-dia-control/audit")
async def api_audit_sdwan_vrf(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sdwan_overlay_vrf_dia(body.get("items"))


@router.post("/network/sdwan-overlay-vrf-dia-control.md", response_class=PlainTextResponse)
async def md_audit_sdwan_vrf(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sdwan_overlay_vrf_dia(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
