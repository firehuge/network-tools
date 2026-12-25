"""Active Directory LDAPS, Kerberos & Tier-0 Domain Controller Perimeter Auditor.

Evaluates network-layer Tier-0 Active Directory defenses: cleartext LDAP/389
blocked at firewall, LDAPS/636 + SMB signing enforced, DC outbound internet
explicitly denied, Tier-0 PAW/bastion-only admin ports, and RPC port restriction.
Aligned with CISA AD Hardening, NIST SP 800-53 AC-6, and DISA AD STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_AD_PERIMETER = [
    ("ad_forest_zone", "Active Directory forest or Tier-0 DC network zone", "text"),
    ("dc_count", "Number of domain controllers in zone", "int"),
    ("cleartext_ldap_blocked", "Cleartext LDAP/389 blocked across network boundaries", "bool"),
    ("dc_internet_egress_denied", "Domain controller outbound internet egress explicitly denied", "bool"),
    ("tier0_admin_paw_only", "RDP/WinRM/SSH to DCs restricted to Tier-0 PAW/bastion only", "bool"),
    ("smb_signing_ntlmv1_blocked", "SMB signing enforced and NTLMv1/SMBv1 blocked at firewall", "bool"),
    ("rpc_ephemeral_scoped", "Dynamic RPC ports scoped via explicit App-ID/firewall profile", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Tier-0 AD perimeter findings", "text"),
]

_DEMO_FORESTS = [
    {
        "ad_forest_zone": "corp-tier0-ad-prod",
        "dc_count": 4,
        "cleartext_ldap_blocked": True,
        "dc_internet_egress_denied": True,
        "tier0_admin_paw_only": True,
        "smb_signing_ntlmv1_blocked": True,
        "rpc_ephemeral_scoped": True,
    },
    {
        "ad_forest_zone": "acquired-branch-ad-flat",
        "dc_count": 2,
        "cleartext_ldap_blocked": False,
        "dc_internet_egress_denied": False,
        "tier0_admin_paw_only": False,
        "smb_signing_ntlmv1_blocked": False,
        "rpc_ephemeral_scoped": False,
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


def audit_ad_dc_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FORESTS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("cleartext_ldap_blocked", False):
            risk += 25
            notes.append("Cleartext LDAP/389 permitted across network zones (enforce LDAPS/636)")
        if not item.get("dc_internet_egress_denied", False):
            risk += 25
            notes.append("Domain controllers have outbound internet access (C2 exfil risk)")
        if not item.get("tier0_admin_paw_only", False):
            risk += 20
            notes.append("DC admin ports reachable from general user/server VLANs")
        if not item.get("smb_signing_ntlmv1_blocked", False):
            risk += 20
            notes.append("SMBv1/NTLMv1 or unsigned SMB permitted to DCs (relay risk)")
        if not item.get("rpc_ephemeral_scoped", False):
            risk += 10
            notes.append("Unscoped high-port RPC exposure instead of App-ID/MSRDC profile")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ad_forest_zone": str(item.get("ad_forest_zone", "unknown")),
            "dc_count": int(item.get("dc_count", 0)),
            "cleartext_ldap_blocked": bool(item.get("cleartext_ldap_blocked", False)),
            "dc_internet_egress_denied": bool(item.get("dc_internet_egress_denied", False)),
            "tier0_admin_paw_only": bool(item.get("tier0_admin_paw_only", False)),
            "smb_signing_ntlmv1_blocked": bool(item.get("smb_signing_ntlmv1_blocked", False)),
            "rpc_ephemeral_scoped": bool(item.get("rpc_ephemeral_scoped", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_active_directory_ldaps_kerberos_perimeter_auditor",
        "standards": ["CISA AD Hardening", "NIST SP 800-53 AC-6", "DISA AD STIG"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Active Directory Tier-0 DC & LDAPS Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **AD Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| AD Zone | DCs | No LDAP/389 | No DC Inet | PAW-Only | SMB Sign | Grade | Findings |",
        "| --- | ---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ad_forest_zone']} | {r['dc_count']} | "
            f"{'Yes' if r['cleartext_ldap_blocked'] else 'No'} | "
            f"{'Yes' if r['dc_internet_egress_denied'] else 'No'} | "
            f"{'Yes' if r['tier0_admin_paw_only'] else 'No'} | "
            f"{'Yes' if r['smb_signing_ntlmv1_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ad-ldaps-kerberos-perimeter/audit")
async def api_audit_ad_perimeter(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ad_dc_perimeter(body.get("items"))


@router.post("/network/ad-ldaps-kerberos-perimeter.md", response_class=PlainTextResponse)
async def md_audit_ad_perimeter(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ad_dc_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
