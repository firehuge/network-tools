"""Enterprise IPv6 Dual-Stack Firewall Policy Parity, RA-Guard & DHCPv6-Shield Auditor.

Evaluates dual-stack and IPv6 networks for 100% IPv4/IPv6 firewall rule parity
(preventing shadow-IPv6 bypasses), L2 RA-Guard (RFC 6105) & DHCPv6-Guard (RFC
7610), ICMPv6 NDP rate-limiting & extension-header filtering (RFC 7112), zero
unintended Teredo/6to4/ISATAP transition tunnels, and SIEM rogue-RA alerting.
Aligned with OMB M-21-07 IPv6 Mandate, NIST SP 800-119 & RFC 9099.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IPV6_PARITY = [
    ("ipv6_network_domain", "Enterprise dual-stack or IPv6-only campus/DC/cloud network domain", "text"),
    ("ipv6_enforcement_stack", "IPv6 Control Stack (PAN-OS Dual-Stack Policy + Cisco RA-Guard + DHCPv6-Shield)", "text"),
    ("ipv4_ipv6_fw_policy_parity", "100% firewall policy, IPS and threat-profile parity between IPv4 and IPv6 rules", "bool"),
    ("l2_raguard_dhcpv6_shield_on", "L2 access switches enforce IPv6 RA-Guard (RFC 6105) & DHCPv6-Guard (RFC 7610)", "bool"),
    ("icmpv6_ndp_ext_header_filtered", "ICMPv6 NDP cache rate-limited and malformed/atomic extension headers dropped (RFC 7112)", "bool"),
    ("teredo_6to4_isatap_blocked", "Unintended Teredo, 6to4 and ISATAP IPv6 transition tunnels blocked at perimeter", "bool"),
    ("rogue_ra_ipv6_bypass_siem", "Rogue Router Advertisements, rogue DHCPv6 and IPv6 policy hits alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IPv6 dual-stack parity, RA-Guard & transition-tunnel findings", "text"),
]

_DEMO_IPV6 = [
    {
        "ipv6_network_domain": "prod-dualstack-omb-m2107-hardened",
        "ipv6_enforcement_stack": "PAN-OS Dual-Stack Parity + Catalyst RA-Guard/DHCPv6-Shield + No Teredo/6to4",
        "ipv4_ipv6_fw_policy_parity": True,
        "l2_raguard_dhcpv6_shield_on": True,
        "icmpv6_ndp_ext_header_filtered": True,
        "teredo_6to4_isatap_blocked": True,
        "rogue_ra_ipv6_bypass_siem": True,
    },
    {
        "ipv6_network_domain": "campus-shadow-ipv6-no-raguard",
        "ipv6_enforcement_stack": "Shadow IPv6 LAN (Implicit Allow-All IPv6 / No RA-Guard / Open Teredo Tunnels)",
        "ipv4_ipv6_fw_policy_parity": False,
        "l2_raguard_dhcpv6_shield_on": False,
        "icmpv6_ndp_ext_header_filtered": False,
        "teredo_6to4_isatap_blocked": False,
        "rogue_ra_ipv6_bypass_siem": False,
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


def audit_ipv6_dualstack_raguard_parity(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IPV6
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ipv4_ipv6_fw_policy_parity", False):
            risk += 30
            notes.append("Missing IPv4/IPv6 firewall parity creates shadow-IPv6 bypass around IPv4 controls")
        if not item.get("l2_raguard_dhcpv6_shield_on", False):
            risk += 25
            notes.append("Missing RA-Guard/DHCPv6-Guard allows mitm6 rogue-RA DNS takeover on Windows LANs")
        if not item.get("teredo_6to4_isatap_blocked", False):
            risk += 20
            notes.append("Unblocked Teredo/6to4/ISATAP tunnels allow covert C2 bypass of perimeter proxies")
        if not item.get("icmpv6_ndp_ext_header_filtered", False):
            risk += 15
            notes.append("Unfiltered IPv6 extension headers & NDP floods risk router CPU/cache exhaustion")
        if not item.get("rogue_ra_ipv6_bypass_siem", False):
            risk += 10
            notes.append("Rogue-RA drops and IPv6 firewall events not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ipv6_network_domain": str(item.get("ipv6_network_domain", "unknown")),
            "ipv6_enforcement_stack": str(item.get("ipv6_enforcement_stack", "unknown")),
            "ipv4_ipv6_fw_policy_parity": bool(item.get("ipv4_ipv6_fw_policy_parity", False)),
            "l2_raguard_dhcpv6_shield_on": bool(item.get("l2_raguard_dhcpv6_shield_on", False)),
            "icmpv6_ndp_ext_header_filtered": bool(item.get("icmpv6_ndp_ext_header_filtered", False)),
            "teredo_6to4_isatap_blocked": bool(item.get("teredo_6to4_isatap_blocked", False)),
            "rogue_ra_ipv6_bypass_siem": bool(item.get("rogue_ra_ipv6_bypass_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ipv6_dualstack_ra_guard_dhcpv6_firewall_parity_auditor",
        "standards": ["OMB M-21-07 IPv6 Mandate", "NIST SP 800-119", "RFC 9099"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IPv6 Dual-Stack Firewall Policy Parity, RA-Guard & DHCPv6-Shield Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IPv6 Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| IPv6 Domain | Stack | v4/v6 Parity | RA/DHCPv6 Guard | NDP/ExtHdr | No Teredo | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ipv6_network_domain']} | {r['ipv6_enforcement_stack']} | "
            f"{'Yes' if r['ipv4_ipv6_fw_policy_parity'] else 'No'} | "
            f"{'Yes' if r['l2_raguard_dhcpv6_shield_on'] else 'No'} | "
            f"{'Yes' if r['icmpv6_ndp_ext_header_filtered'] else 'No'} | "
            f"{'Yes' if r['teredo_6to4_isatap_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-dualstack-raguard-fw-parity/audit")
async def api_audit_ipv6_parity(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ipv6_dualstack_raguard_parity(body.get("items"))


@router.post("/network/ipv6-dualstack-raguard-fw-parity.md", response_class=PlainTextResponse)
async def md_audit_ipv6_parity(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ipv6_dualstack_raguard_parity(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
