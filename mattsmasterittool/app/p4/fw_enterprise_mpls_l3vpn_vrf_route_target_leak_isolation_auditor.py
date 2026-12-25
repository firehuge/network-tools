"""Enterprise MPLS L3VPN / Carrier VRF Route-Target Leak & Overlay Crypto Auditor.

Evaluates MPLS L3VPN & multi-VRF backbones for strict Route-Target (RT)
import/export governance preventing cross-VRF tenant leaks, authenticated
PE-CE BGP/OSPF peering with prefix caps, untrusted PE MPLS label-spoofing
filters (RFC 4381), encrypted IPsec/GETVPN overlay over carrier MPLS, and SIEM.
Aligned with RFC 4381 MPLS Security, NIST SP 800-53 SC-7/SC-8 & DoD MPLS STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MPLS_VRF = [
    ("mpls_vrf_backbone", "Enterprise MPLS L3VPN or multi-VRF carrier WAN backbone", "text"),
    ("mpls_stack", "MPLS Stack (Cisco ASR/IOS-XR, Juniper MX + GETVPN/IPsec Overlay)", "text"),
    ("vrf_rt_leak_guards_enforced", "Strict VRF Route-Target import/export policy verified with zero unintended cross-VRF leaks", "bool"),
    ("pe_ce_auth_prefix_limits_on", "PE-CE BGP/OSPF routing sessions enforce MD5/TCP-AO auth and strict max-prefix caps", "bool"),
    ("untrusted_label_spoof_filtered", "MPLS label-injection filtering enforced on all untrusted CE/external PE interfaces (RFC 4381)", "bool"),
    ("carrier_mpls_ipsec_encrypted", "Sensitive traffic over third-party carrier MPLS is encrypted via IPsec/DMVPN/GETVPN overlay", "bool"),
    ("vrf_leak_pe_flap_siem", "VRF route-table anomalies, max-prefix trips and PE-CE flaps stream to NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified MPLS L3VPN VRF route-target leak & overlay encryption findings", "text"),
]

_DEMO_MPLS = [
    {
        "mpls_vrf_backbone": "prod-carrier-mpls-getvpn-strict-vrf",
        "mpls_stack": "Cisco IOS-XR + GETVPN AES-256-GCM Overlay (Strict VRF RT + PE-CE Auth + RFC 4381)",
        "vrf_rt_leak_guards_enforced": True,
        "pe_ce_auth_prefix_limits_on": True,
        "untrusted_label_spoof_filtered": True,
        "carrier_mpls_ipsec_encrypted": True,
        "vrf_leak_pe_flap_siem": True,
    },
    {
        "mpls_vrf_backbone": "legacy-plaintext-carrier-mpls-shared-rt",
        "mpls_stack": "Cleartext Carrier MPLS (Shared Corp/Guest RT / Unauth PE-CE / No Overlay Crypto)",
        "vrf_rt_leak_guards_enforced": False,
        "pe_ce_auth_prefix_limits_on": False,
        "untrusted_label_spoof_filtered": False,
        "carrier_mpls_ipsec_encrypted": False,
        "vrf_leak_pe_flap_siem": False,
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


def audit_mpls_l3vpn_vrf_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MPLS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("vrf_rt_leak_guards_enforced", False):
            risk += 30
            notes.append("Misconfigured VRF Route-Target import/export leaks sensitive corp routes into guest/partner VRFs")
        if not item.get("carrier_mpls_ipsec_encrypted", False):
            risk += 25
            notes.append("Unencrypted third-party carrier MPLS violates zero-trust & exposes plaintext WAN traffic")
        if not item.get("pe_ce_auth_prefix_limits_on", False):
            risk += 20
            notes.append("Unauthenticated PE-CE peering without max-prefix limits risks route-table exhaustion & hijacking")
        if not item.get("untrusted_label_spoof_filtered", False):
            risk += 15
            notes.append("Missing RFC 4381 MPLS label-spoofing filters on untrusted interfaces risks VRF hopping")
        if not item.get("vrf_leak_pe_flap_siem", False):
            risk += 10
            notes.append("VRF route-leak anomalies and PE-CE flaps not forwarded to NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mpls_vrf_backbone": str(item.get("mpls_vrf_backbone", "unknown")),
            "mpls_stack": str(item.get("mpls_stack", "unknown")),
            "vrf_rt_leak_guards_enforced": bool(item.get("vrf_rt_leak_guards_enforced", False)),
            "pe_ce_auth_prefix_limits_on": bool(item.get("pe_ce_auth_prefix_limits_on", False)),
            "untrusted_label_spoof_filtered": bool(item.get("untrusted_label_spoof_filtered", False)),
            "carrier_mpls_ipsec_encrypted": bool(item.get("carrier_mpls_ipsec_encrypted", False)),
            "vrf_leak_pe_flap_siem": bool(item.get("vrf_leak_pe_flap_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_mpls_l3vpn_vrf_route_target_leak_isolation_auditor",
        "standards": ["RFC 4381 MPLS Security", "NIST SP 800-53 SC-7/SC-8", "DoD MPLS STIG"],
        "total_backbones": len(results),
        "critical_backbones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise MPLS L3VPN / Carrier VRF Route-Target Leak & Overlay Crypto Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **MPLS Backbones Audited:** {report['total_backbones']} ({report['critical_backbones']} critical)",
        "",
        "| MPLS Backbone | Stack | VRF RT Lock | PE-CE Auth | RFC 4381 | IPsec Overlay | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mpls_vrf_backbone']} | {r['mpls_stack']} | "
            f"{'Yes' if r['vrf_rt_leak_guards_enforced'] else 'No'} | "
            f"{'Yes' if r['pe_ce_auth_prefix_limits_on'] else 'No'} | "
            f"{'Yes' if r['untrusted_label_spoof_filtered'] else 'No'} | "
            f"{'Yes' if r['carrier_mpls_ipsec_encrypted'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mpls-l3vpn-vrf-rt-leak-isolation/audit")
async def api_audit_mpls_vrf(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mpls_l3vpn_vrf_isolation(body.get("items"))


@router.post("/network/mpls-l3vpn-vrf-rt-leak-isolation.md", response_class=PlainTextResponse)
async def md_audit_mpls_vrf(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mpls_l3vpn_vrf_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
