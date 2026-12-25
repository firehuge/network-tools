"""Enterprise B2B / Third-Party Partner Extranet VPN & Double-NAT Isolation Auditor.

Evaluates B2B vendor/partner IPsec VPNs and MPLS extranets for isolated
partner-DMZ VRF/zones (zero direct partner routing into corp LAN), strict
Double-NAT address hiding, modern IKEv2 AES-256-GCM + PFS Group 14+ crypto,
annual recertification with contract-end auto-decommission, and SIEM alerts.
Aligned with NIST SP 800-53 CA-3 / SC-7 & Third-Party Supply-Chain Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_B2B_VPN = [
    ("partner_vpn_gateway", "Enterprise B2B partner extranet VPN gateway or vendor enclave", "text"),
    ("vpn_stack", "B2B VPN Stack (PAN-OS Extranet Vsys, FortiGate Partner VDOM, Cisco FTD)", "text"),
    ("isolated_partner_dmz_vrf", "Partner VPNs terminate in isolated Extranet DMZ VRF (zero direct corp LAN routing)", "bool"),
    ("double_nat_internal_ip_hidden", "Strict Double-NAT hides internal RFC1918 subnets and prevents partner IP overlap", "bool"),
    ("ikev2_aes256_gcm_pfs_only", "All B2B tunnels enforce IKEv2 + AES-256-GCM/CBC + PFS Group 14+ (zero IKEv1/3DES)", "bool"),
    ("annual_recert_contract_linked", "Every B2B tunnel linked to active vendor contract with annual recert & auto-teardown", "bool"),
    ("partner_lateral_probes_siem", "Out-of-scope partner port-scans and tunnel auth failures alert SOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified B2B third-party extranet VPN isolation & crypto findings", "text"),
]

_DEMO_B2B = [
    {
        "partner_vpn_gateway": "prod-b2b-extranet-vsys-ikev2-nat",
        "vpn_stack": "PAN-OS Partner Extranet Vsys (Isolated DMZ VRF + Double-NAT + IKEv2 AES-256-GCM)",
        "isolated_partner_dmz_vrf": True,
        "double_nat_internal_ip_hidden": True,
        "ikev2_aes256_gcm_pfs_only": True,
        "annual_recert_contract_linked": True,
        "partner_lateral_probes_siem": True,
    },
    {
        "partner_vpn_gateway": "legacy-vendor-ikev1-3des-flat-lan",
        "vpn_stack": "Legacy B2B IPsec (IKEv1/3DES / Direct Internal /16 Route / Expired 2022 Vendor)",
        "isolated_partner_dmz_vrf": False,
        "double_nat_internal_ip_hidden": False,
        "ikev2_aes256_gcm_pfs_only": False,
        "annual_recert_contract_linked": False,
        "partner_lateral_probes_siem": False,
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


def audit_b2b_partner_extranet_vpn(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_B2B
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("isolated_partner_dmz_vrf", False):
            risk += 35
            notes.append("Partner VPN routes directly into internal LAN creating severe supply-chain pivot risk")
        if not item.get("ikev2_aes256_gcm_pfs_only", False):
            risk += 20
            notes.append("Legacy IKEv1/3DES/SHA-1 partner tunnels fail modern cryptographic compliance baselines")
        if not item.get("annual_recert_contract_linked", False):
            risk += 20
            notes.append("Orphaned B2B VPN tunnels remain active after vendor contract termination")
        if not item.get("double_nat_internal_ip_hidden", False):
            risk += 15
            notes.append("Missing Double-NAT exposes internal IP addressing and risks route-overlap collisions")
        if not item.get("partner_lateral_probes_siem", False):
            risk += 10
            notes.append("Partner extranet firewall denies and lateral probes not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "partner_vpn_gateway": str(item.get("partner_vpn_gateway", "unknown")),
            "vpn_stack": str(item.get("vpn_stack", "unknown")),
            "isolated_partner_dmz_vrf": bool(item.get("isolated_partner_dmz_vrf", False)),
            "double_nat_internal_ip_hidden": bool(item.get("double_nat_internal_ip_hidden", False)),
            "ikev2_aes256_gcm_pfs_only": bool(item.get("ikev2_aes256_gcm_pfs_only", False)),
            "annual_recert_contract_linked": bool(item.get("annual_recert_contract_linked", False)),
            "partner_lateral_probes_siem": bool(item.get("partner_lateral_probes_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_third_party_b2b_extranet_partner_vpn_nat_isolation_auditor",
        "standards": ["NIST SP 800-53 CA-3/SC-7", "Third-Party Supply-Chain Network Security"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise B2B / Third-Party Partner Extranet VPN & Double-NAT Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **B2B VPN Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Partner Gateway | VPN Stack | DMZ VRF | Double-NAT | IKEv2 GCM | Recertified | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['partner_vpn_gateway']} | {r['vpn_stack']} | "
            f"{'Yes' if r['isolated_partner_dmz_vrf'] else 'No'} | "
            f"{'Yes' if r['double_nat_internal_ip_hidden'] else 'No'} | "
            f"{'Yes' if r['ikev2_aes256_gcm_pfs_only'] else 'No'} | "
            f"{'Yes' if r['annual_recert_contract_linked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/b2b-partner-extranet-vpn-isolation/audit")
async def api_audit_b2b_vpn(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_b2b_partner_extranet_vpn(body.get("items"))


@router.post("/network/b2b-partner-extranet-vpn-isolation.md", response_class=PlainTextResponse)
async def md_audit_b2b_vpn(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_b2b_partner_extranet_vpn(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
