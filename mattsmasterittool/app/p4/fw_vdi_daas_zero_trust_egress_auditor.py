"""VDI/DaaS Zero-Trust Network Perimeter, Redirection & Egress DLP Auditor.

Evaluates Citrix/Horizon/AVD/WorkSpaces VDI pools for SWG/NGFW egress enforcement,
gateway TLS 1.3 + MFA, session-to-session lateral isolation, clipboard/USB/drive
redirection lock, and ephemeral pool IP-to-user SIEM attribution.
Aligned with NIST SP 800-46r2, HIPAA Security Rule, and PCI-DSS 4.0 Req 1.3.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_VDI_DAAS = [
    ("vdi_pool", "VDI or DaaS desktop pool name", "text"),
    ("platform", "VDI platform (AVD, Citrix, Horizon, WorkSpaces)", "text"),
    ("egress_via_swg_ngfw", "Direct internet blocked; egress routed through SWG/NGFW", "bool"),
    ("gateway_tls13_mfa", "Broker gateway enforces TLS 1.3 and phishing-resistant MFA", "bool"),
    ("lateral_session_isolation", "Host-to-host lateral traffic blocked inside VDI VLAN", "bool"),
    ("clipboard_usb_locked", "Clipboard, USB, and local drive redirection locked down", "bool"),
    ("siem_user_ip_attribution", "Ephemeral VDI IP-to-user mapping streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified VDI/DaaS network findings", "text"),
]

_DEMO_POOLS = [
    {
        "vdi_pool": "finance-privileged-avd-pool",
        "platform": "Azure Virtual Desktop",
        "egress_via_swg_ngfw": True,
        "gateway_tls13_mfa": True,
        "lateral_session_isolation": True,
        "clipboard_usb_locked": True,
        "siem_user_ip_attribution": True,
    },
    {
        "vdi_pool": "contractor-citrix-general",
        "platform": "Citrix DaaS",
        "egress_via_swg_ngfw": False,
        "gateway_tls13_mfa": False,
        "lateral_session_isolation": False,
        "clipboard_usb_locked": False,
        "siem_user_ip_attribution": False,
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


def audit_vdi_daas_egress(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_POOLS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("egress_via_swg_ngfw", False):
            risk += 25
            notes.append("VDI pool has direct internet egress bypassing SWG/NGFW")
        if not item.get("gateway_tls13_mfa", False):
            risk += 25
            notes.append("Gateway missing TLS 1.3 or phishing-resistant MFA")
        if not item.get("lateral_session_isolation", False):
            risk += 20
            notes.append("East-west lateral traffic permitted between VDI desktops")
        if not item.get("clipboard_usb_locked", False):
            risk += 20
            notes.append("Clipboard/USB/drive redirection enables data exfiltration")
        if not item.get("siem_user_ip_attribution", False):
            risk += 10
            notes.append("Missing ephemeral IP-to-user SIEM attribution")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "vdi_pool": str(item.get("vdi_pool", "unknown")),
            "platform": str(item.get("platform", "unknown")),
            "egress_via_swg_ngfw": bool(item.get("egress_via_swg_ngfw", False)),
            "gateway_tls13_mfa": bool(item.get("gateway_tls13_mfa", False)),
            "lateral_session_isolation": bool(item.get("lateral_session_isolation", False)),
            "clipboard_usb_locked": bool(item.get("clipboard_usb_locked", False)),
            "siem_user_ip_attribution": bool(item.get("siem_user_ip_attribution", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_vdi_daas_zero_trust_egress_auditor",
        "standards": ["NIST SP 800-46r2", "HIPAA Security Rule", "PCI-DSS 4.0 Req 1.3"],
        "total_pools": len(results),
        "critical_pools": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# VDI/DaaS Zero-Trust Perimeter & Egress DLP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Pools Audited:** {report['total_pools']} ({report['critical_pools']} critical)",
        "",
        "| VDI Pool | Platform | SWG/NGFW | TLS1.3+MFA | Lateral Lock | DLP Lock | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['vdi_pool']} | {r['platform']} | "
            f"{'Yes' if r['egress_via_swg_ngfw'] else 'No'} | "
            f"{'Yes' if r['gateway_tls13_mfa'] else 'No'} | "
            f"{'Yes' if r['lateral_session_isolation'] else 'No'} | "
            f"{'Yes' if r['clipboard_usb_locked'] else 'No'} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/vdi-daas-zero-trust-egress/audit")
async def api_audit_vdi_daas(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_vdi_daas_egress(body.get("items"))


@router.post("/network/vdi-daas-zero-trust-egress.md", response_class=PlainTextResponse)
async def md_audit_vdi_daas(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_vdi_daas_egress(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
