"""Enterprise IPv6 Dual-Stack Firewall Policy Parity, RA-Guard & NDP Security Auditor.

Evaluates dual-stack networks for 100% IPv6/IPv4 firewall policy parity
(eliminating shadow IPv6 bypasses), switchport RA-Guard + DHCPv6-Guard,
blocking unmanaged 6to4/Teredo/ISATAP transition tunnels, RFC 4890 ICMPv6
filtering, and SIEM rogue-RA/NDP-spoof alerting.
Aligned with NIST SP 800-119 (Guidelines for Secure IPv6) and RFC 4890/7113.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IPV6_PARITY = [
    ("dualstack_domain", "Enterprise dual-stack perimeter or campus VLAN domain", "text"),
    ("ipv6_stack", "Edge/Switch Platform (PAN-OS Dual-Stack, FortiGate IPv6, Cisco Catalyst FHS)", "text"),
    ("ipv6_ipv4_fw_policy_parity", "IPv6 firewall rules match IPv4 default-deny posture (zero shadow IPv6 bypasses)", "bool"),
    ("ra_guard_dhcpv6_guard_on", "First-Hop Security enforces IPv6 RA-Guard, DHCPv6-Guard & Neighbor Inspection", "bool"),
    ("transition_tunnels_blocked", "Unmanaged transition tunnels (6to4, Teredo UDP/3544, ISATAP) explicitly blocked", "bool"),
    ("icmpv6_rfc4890_filtered", "ICMPv6 filtered & rate-limited per RFC 4890 (blocking RH0 & ND exhaustion)", "bool"),
    ("rogue_ra_ndp_alerts_siem", "Rogue IPv6 Router Advertisements and NDP spoof attempts alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IPv6 dual-stack policy parity & RA-Guard findings", "text"),
]

_DEMO_IPV6 = [
    {
        "dualstack_domain": "prod-dualstack-edge-fhs-01",
        "ipv6_stack": "PAN-OS Dual-Stack + Cisco FHS RA-Guard / DHCPv6-Guard",
        "ipv6_ipv4_fw_policy_parity": True,
        "ra_guard_dhcpv6_guard_on": True,
        "transition_tunnels_blocked": True,
        "icmpv6_rfc4890_filtered": True,
        "rogue_ra_ndp_alerts_siem": True,
    },
    {
        "dualstack_domain": "unmonitored-ipv6-shadow-lan",
        "ipv6_stack": "IPv4-Only Firewall Policy (Link-Local IPv6 & Teredo Unrestricted)",
        "ipv6_ipv4_fw_policy_parity": False,
        "ra_guard_dhcpv6_guard_on": False,
        "transition_tunnels_blocked": False,
        "icmpv6_rfc4890_filtered": False,
        "rogue_ra_ndp_alerts_siem": False,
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
        if not item.get("ipv6_ipv4_fw_policy_parity", False):
            risk += 30
            notes.append("IPv6 firewall policy lacks IPv4 parity (shadow IPv6 bypass risk)")
        if not item.get("ra_guard_dhcpv6_guard_on", False):
            risk += 25
            notes.append("Missing IPv6 RA-Guard/DHCPv6-Guard enables MITM6 rogue-DNS/RA hijacking")
        if not item.get("transition_tunnels_blocked", False):
            risk += 20
            notes.append("Unmanaged Teredo/6to4/ISATAP tunnels allow endpoints to bypass IPv4 firewalls")
        if not item.get("icmpv6_rfc4890_filtered", False):
            risk += 15
            notes.append("ICMPv6 not filtered per RFC 4890 (neighbor-cache exhaustion & recon risk)")
        if not item.get("rogue_ra_ndp_alerts_siem", False):
            risk += 10
            notes.append("Rogue IPv6 RA and NDP spoofing alerts not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dualstack_domain": str(item.get("dualstack_domain", "unknown")),
            "ipv6_stack": str(item.get("ipv6_stack", "unknown")),
            "ipv6_ipv4_fw_policy_parity": bool(item.get("ipv6_ipv4_fw_policy_parity", False)),
            "ra_guard_dhcpv6_guard_on": bool(item.get("ra_guard_dhcpv6_guard_on", False)),
            "transition_tunnels_blocked": bool(item.get("transition_tunnels_blocked", False)),
            "icmpv6_rfc4890_filtered": bool(item.get("icmpv6_rfc4890_filtered", False)),
            "rogue_ra_ndp_alerts_siem": bool(item.get("rogue_ra_ndp_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ipv6_dualstack_ra_guard_ndp_firewall_parity_auditor",
        "standards": ["NIST SP 800-119 (Secure IPv6)", "RFC 4890 / RFC 7113"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IPv6 Dual-Stack Firewall Policy Parity, RA-Guard & NDP Security Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Dual-Stack Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | Platform | v4/v6 Parity | RA-Guard | No Tunnels | RFC4890 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dualstack_domain']} | {r['ipv6_stack']} | "
            f"{'Yes' if r['ipv6_ipv4_fw_policy_parity'] else 'No'} | "
            f"{'Yes' if r['ra_guard_dhcpv6_guard_on'] else 'No'} | "
            f"{'Yes' if r['transition_tunnels_blocked'] else 'No'} | "
            f"{'Yes' if r['icmpv6_rfc4890_filtered'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-dualstack-raguard-parity/audit")
async def api_audit_ipv6_parity(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ipv6_dualstack_raguard_parity(body.get("items"))


@router.post("/network/ipv6-dualstack-raguard-parity.md", response_class=PlainTextResponse)
async def md_audit_ipv6_parity(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ipv6_dualstack_raguard_parity(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
