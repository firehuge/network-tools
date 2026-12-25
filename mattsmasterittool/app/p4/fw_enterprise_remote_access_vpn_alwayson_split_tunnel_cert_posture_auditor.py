"""Enterprise Remote-Access VPN Always-On, Split-Tunnel & HIP Cert-Posture Auditor.

Evaluates remote-access VPN gateways (GlobalProtect, Cisco Secure Client,
FortiClient) for pre-logon Always-On machine-cert + phishing-resistant MFA,
governed split-tunneling (no uninspected bypass), HIP/EDR health gating,
disabled legacy SSL-VPN web-portal CVE surface, and SIEM impossible-travel alerts.
Aligned with CISA/NSA VPN Hardening Guide & NIST SP 800-77r1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_RAVPN_HIP = [
    ("ravpn_gateway_cluster", "Enterprise remote-access VPN gateway cluster or regional portal", "text"),
    ("ravpn_stack", "RA-VPN Stack (PAN-OS GlobalProtect, Cisco Secure Client, FortiClient ZTNA)", "text"),
    ("alwayson_cert_fido2_mfa", "Pre-logon Always-On VPN requires machine PKI cert + phishing-resistant FIDO2/SAML MFA", "bool"),
    ("split_tunnel_strictly_governed", "Split-tunneling blocked or strictly app-pinned (zero uninspected general internet bypass)", "bool"),
    ("hip_edr_posture_gating_on", "Host Information Profile (HIP) blocks endpoints missing healthy EDR, disk-encryption or OS patches", "bool"),
    ("legacy_webvpn_portal_disabled", "Legacy clientless SSL-VPN web-portal disabled to eliminate high-severity edge RCE surface", "bool"),
    ("vpn_bruteforce_travel_siem", "Password-spray, impossible-travel logins and HIP posture failures alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Remote-Access VPN Always-On, split-tunnel & HIP posture findings", "text"),
]

_DEMO_RAVPN = [
    {
        "ravpn_gateway_cluster": "prod-globalprotect-alwayson-fido2-hip",
        "ravpn_stack": "PAN-OS GlobalProtect (Machine Cert + FIDO2 SAML + HIP EDR Gate + No WebVPN)",
        "alwayson_cert_fido2_mfa": True,
        "split_tunnel_strictly_governed": True,
        "hip_edr_posture_gating_on": True,
        "legacy_webvpn_portal_disabled": True,
        "vpn_bruteforce_travel_siem": True,
    },
    {
        "ravpn_gateway_cluster": "legacy-sslvpn-password-only-webportal",
        "ravpn_stack": "Legacy SSL-VPN Portal (Password+SMS / Full Split-Tunnel / No HIP / Open WebVPN)",
        "alwayson_cert_fido2_mfa": False,
        "split_tunnel_strictly_governed": False,
        "hip_edr_posture_gating_on": False,
        "legacy_webvpn_portal_disabled": False,
        "vpn_bruteforce_travel_siem": False,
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


def audit_ravpn_alwayson_splittunnel_hip(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_RAVPN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("alwayson_cert_fido2_mfa", False):
            risk += 30
            notes.append("Password-only or non-phishing-resistant VPN auth is the #1 ransomware initial-access vector")
        if not item.get("legacy_webvpn_portal_disabled", False):
            risk += 25
            notes.append("Exposed legacy clientless SSL-VPN web-portal creates severe zero-day edge RCE risk")
        if not item.get("hip_edr_posture_gating_on", False):
            risk += 20
            notes.append("Missing HIP/EDR posture gating allows unmanaged BYOD or infected laptops onto corp LAN")
        if not item.get("split_tunnel_strictly_governed", False):
            risk += 15
            notes.append("Unrestricted split-tunneling lets remote endpoints dual-home onto untrusted hotel/public Wi-Fi")
        if not item.get("vpn_bruteforce_travel_siem", False):
            risk += 10
            notes.append("VPN password-spray and impossible-travel anomalies not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ravpn_gateway_cluster": str(item.get("ravpn_gateway_cluster", "unknown")),
            "ravpn_stack": str(item.get("ravpn_stack", "unknown")),
            "alwayson_cert_fido2_mfa": bool(item.get("alwayson_cert_fido2_mfa", False)),
            "split_tunnel_strictly_governed": bool(item.get("split_tunnel_strictly_governed", False)),
            "hip_edr_posture_gating_on": bool(item.get("hip_edr_posture_gating_on", False)),
            "legacy_webvpn_portal_disabled": bool(item.get("legacy_webvpn_portal_disabled", False)),
            "vpn_bruteforce_travel_siem": bool(item.get("vpn_bruteforce_travel_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_remote_access_vpn_alwayson_split_tunnel_cert_posture_auditor",
        "standards": ["CISA/NSA VPN Hardening Guide", "NIST SP 800-77r1"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Remote-Access VPN Always-On, Split-Tunnel & HIP Cert-Posture Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **VPN Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| VPN Gateway | Stack | Cert+FIDO2 | Split-Tun | HIP EDR | No WebVPN | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ravpn_gateway_cluster']} | {r['ravpn_stack']} | "
            f"{'Yes' if r['alwayson_cert_fido2_mfa'] else 'No'} | "
            f"{'Yes' if r['split_tunnel_strictly_governed'] else 'No'} | "
            f"{'Yes' if r['hip_edr_posture_gating_on'] else 'No'} | "
            f"{'Yes' if r['legacy_webvpn_portal_disabled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ravpn-alwayson-splittunnel-hip-sec/audit")
async def api_audit_ravpn_hip(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ravpn_alwayson_splittunnel_hip(body.get("items"))


@router.post("/network/ravpn-alwayson-splittunnel-hip-sec.md", response_class=PlainTextResponse)
async def md_audit_ravpn_hip(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ravpn_alwayson_splittunnel_hip(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
