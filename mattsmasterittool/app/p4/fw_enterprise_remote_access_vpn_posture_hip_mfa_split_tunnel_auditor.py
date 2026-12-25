"""Enterprise Remote-Access VPN MFA, Device-HIP Posture & Split-Tunnel Auditor.

Evaluates remote-access VPN concentrators (Palo Alto GlobalProtect, Cisco
AnyConnect, FortiClient EMS, WireGuard Enterprise) for phishing-resistant
SAML/FIDO2 MFA + machine-cert auth, Host Information Profile (HIP) EDR/disk
posture gates, strict split-tunnel policy, session timeouts, and SIEM geo-alerts.
Aligned with NIST SP 800-46 Rev 2, CISA Selecting and Hardening Remote Access VPNs.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_RAVPN_HIP = [
    ("vpn_gateway", "Enterprise remote-access VPN gateway or portal name", "text"),
    ("vpn_platform", "VPN Platform (GlobalProtect, Cisco Secure Client, FortiClient, WireGuard)", "text"),
    ("phish_resistant_mfa_and_cert", "Enforces phishing-resistant SAML/FIDO2 MFA plus managed device certificate", "bool"),
    ("hip_edr_disk_enc_enforced", "HIP device posture gate blocks endpoints lacking healthy EDR or BitLocker/FileVault", "bool"),
    ("split_tunnel_strict_or_full", "Full-tunnel or strictly allowlisted SaaS-only split-tunnel enforced", "bool"),
    ("session_timeout_and_patched", "Idle/max session timeouts enforced and gateway patched against known CVEs", "bool"),
    ("vpn_geo_anomaly_siem", "Impossible-travel, password-spray and rogue-country VPN logins alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified remote-access VPN MFA, HIP & split-tunnel findings", "text"),
]

_DEMO_RAVPN = [
    {
        "vpn_gateway": "gp-us-east-globalprotect-01",
        "vpn_platform": "Palo Alto GlobalProtect (SAML FIDO2 + Machine Cert + HIP)",
        "phish_resistant_mfa_and_cert": True,
        "hip_edr_disk_enc_enforced": True,
        "split_tunnel_strict_or_full": True,
        "session_timeout_and_patched": True,
        "vpn_geo_anomaly_siem": True,
    },
    {
        "vpn_gateway": "legacy-sslvpn-password-only",
        "vpn_platform": "Unpatched SSL-VPN Portal (Password-Only / Unmanaged BYOD Allowed)",
        "phish_resistant_mfa_and_cert": False,
        "hip_edr_disk_enc_enforced": False,
        "split_tunnel_strict_or_full": False,
        "session_timeout_and_patched": False,
        "vpn_geo_anomaly_siem": False,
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


def audit_ravpn_mfa_hip_split_tunnel(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_RAVPN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("phish_resistant_mfa_and_cert", False):
            risk += 30
            notes.append("VPN lacks phishing-resistant MFA or managed device certificate enforcement")
        if not item.get("session_timeout_and_patched", False):
            risk += 25
            notes.append("VPN gateway unpatched or allows indefinite sessions without re-authentication")
        if not item.get("hip_edr_disk_enc_enforced", False):
            risk += 20
            notes.append("No HIP posture gate verifying EDR health and full-disk encryption pre-connect")
        if not item.get("split_tunnel_strict_or_full", False):
            risk += 15
            notes.append("Unrestricted split-tunnel allows remote endpoints to bypass corporate inspection")
        if not item.get("vpn_geo_anomaly_siem", False):
            risk += 10
            notes.append("VPN impossible-travel and brute-force logins not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "vpn_gateway": str(item.get("vpn_gateway", "unknown")),
            "vpn_platform": str(item.get("vpn_platform", "unknown")),
            "phish_resistant_mfa_and_cert": bool(item.get("phish_resistant_mfa_and_cert", False)),
            "hip_edr_disk_enc_enforced": bool(item.get("hip_edr_disk_enc_enforced", False)),
            "split_tunnel_strict_or_full": bool(item.get("split_tunnel_strict_or_full", False)),
            "session_timeout_and_patched": bool(item.get("session_timeout_and_patched", False)),
            "vpn_geo_anomaly_siem": bool(item.get("vpn_geo_anomaly_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_remote_access_vpn_posture_hip_mfa_split_tunnel_auditor",
        "standards": ["NIST SP 800-46 Rev 2", "CISA Remote Access VPN Hardening"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Remote-Access VPN MFA, Device-HIP Posture & Split-Tunnel Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **VPN Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| VPN Gateway | Platform | MFA+Cert | HIP Gate | Split Pol | Patched | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['vpn_gateway']} | {r['vpn_platform']} | "
            f"{'Yes' if r['phish_resistant_mfa_and_cert'] else 'No'} | "
            f"{'Yes' if r['hip_edr_disk_enc_enforced'] else 'No'} | "
            f"{'Yes' if r['split_tunnel_strict_or_full'] else 'No'} | "
            f"{'Yes' if r['session_timeout_and_patched'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ravpn-mfa-hip-split-tunnel/audit")
async def api_audit_ravpn_hip(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ravpn_mfa_hip_split_tunnel(body.get("items"))


@router.post("/network/ravpn-mfa-hip-split-tunnel.md", response_class=PlainTextResponse)
async def md_audit_ravpn_hip(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ravpn_mfa_hip_split_tunnel(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
