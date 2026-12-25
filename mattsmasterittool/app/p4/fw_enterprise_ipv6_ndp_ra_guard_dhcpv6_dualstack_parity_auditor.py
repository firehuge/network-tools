"""Enterprise IPv6 Dual-Stack Firewall Parity, RA-Guard & DHCPv6-Guard Auditor.

Evaluates dual-stack enterprise networks for 1:1 IPv6-to-IPv4 NGFW security
policy parity, L2 switch RA-Guard/DHCPv6-Guard/SAVI anti-spoofing, blocked
uninspected 6to4/Teredo/ISATAP tunnels, RFC 4890 ICMPv6 filtering, and SIEM
IPv6 flow/NDP alerting.
Aligned with NIST SP 800-119 (IPv6 Security), OMB M-21-07, and RFC 4890.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IPV6_PARITY = [
    ("dualstack_segment", "Dual-stack enterprise VLAN or perimeter firewall zone", "text"),
    ("infra_stack", "Stack (Palo Alto PAN-OS + Cisco Cat9K FHS, FortiGate + Arista)", "text"),
    ("ipv6_ipv4_policy_parity", "NGFW enforces 1:1 IPv6-to-IPv4 security, IPS, URL and DLP policy parity", "bool"),
    ("ra_dhcpv6_guard_savi", "Access switches enforce IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard, SAVI)", "bool"),
    ("transition_tunnels_blocked", "Uninspected 6to4, Teredo (UDP/3544) and ISATAP tunnels blocked at edge", "bool"),
    ("icmpv6_rfc4890_filtered", "ICMPv6 filtered per RFC 4890 (required NDP/PTB only; redirects/type-0 dropped)", "bool"),
    ("ipv6_ndp_flows_siem", "IPv6 NGFW flow logs and rogue-RA switch violations streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IPv6 dual-stack & First-Hop Security findings", "text"),
]

_DEMO_IPV6 = [
    {
        "dualstack_segment": "campus-dualstack-2001db8-prod",
        "infra_stack": "Palo Alto PAN-OS 11 + Cisco Catalyst 9300 FHS",
        "ipv6_ipv4_policy_parity": True,
        "ra_dhcpv6_guard_savi": True,
        "transition_tunnels_blocked": True,
        "icmpv6_rfc4890_filtered": True,
        "ipv6_ndp_flows_siem": True,
    },
    {
        "dualstack_segment": "branch-shadow-ipv6-unfiltered",
        "infra_stack": "IPv4-Only Firewall Rules (Rogue RA Possible)",
        "ipv6_ipv4_policy_parity": False,
        "ra_dhcpv6_guard_savi": False,
        "transition_tunnels_blocked": False,
        "icmpv6_rfc4890_filtered": False,
        "ipv6_ndp_flows_siem": False,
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


def audit_ipv6_dualstack_parity(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IPV6
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ipv6_ipv4_policy_parity", False):
            risk += 30
            notes.append("IPv6 firewall rules lag IPv4 policy, creating shadow IPv6 security bypass")
        if not item.get("ra_dhcpv6_guard_savi", False):
            risk += 25
            notes.append("Access switches lack RA-Guard/DHCPv6-Guard (mitm6 / rogue-RA hijack risk)")
        if not item.get("transition_tunnels_blocked", False):
            risk += 20
            notes.append("6to4/Teredo/ISATAP IPv6-in-IPv4 tunnels can bypass perimeter inspection")
        if not item.get("icmpv6_rfc4890_filtered", False):
            risk += 15
            notes.append("ICMPv6 unfiltered or permits dangerous redirect/routing-header types")
        if not item.get("ipv6_ndp_flows_siem", False):
            risk += 10
            notes.append("IPv6 traffic logs and RA-Guard violations not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dualstack_segment": str(item.get("dualstack_segment", "unknown")),
            "infra_stack": str(item.get("infra_stack", "unknown")),
            "ipv6_ipv4_policy_parity": bool(item.get("ipv6_ipv4_policy_parity", False)),
            "ra_dhcpv6_guard_savi": bool(item.get("ra_dhcpv6_guard_savi", False)),
            "transition_tunnels_blocked": bool(item.get("transition_tunnels_blocked", False)),
            "icmpv6_rfc4890_filtered": bool(item.get("icmpv6_rfc4890_filtered", False)),
            "ipv6_ndp_flows_siem": bool(item.get("ipv6_ndp_flows_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ipv6_ndp_ra_guard_dhcpv6_dualstack_parity_auditor",
        "standards": ["NIST SP 800-119", "OMB M-21-07", "RFC 4890"],
        "total_segments": len(results),
        "critical_segments": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IPv6 Dual-Stack Firewall Parity, RA-Guard & DHCPv6-Guard Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Dual-Stack Segments Audited:** {report['total_segments']} ({report['critical_segments']} critical)",
        "",
        "| Segment | Stack | v6/v4 Parity | RA/DHCPv6 | Block Tunnels | RFC4890 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dualstack_segment']} | {r['infra_stack']} | "
            f"{'Yes' if r['ipv6_ipv4_policy_parity'] else 'No'} | "
            f"{'Yes' if r['ra_dhcpv6_guard_savi'] else 'No'} | "
            f"{'Yes' if r['transition_tunnels_blocked'] else 'No'} | "
            f"{'Yes' if r['icmpv6_rfc4890_filtered'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-dualstack-raguard-dhcpv6-parity/audit")
async def api_audit_ipv6_parity(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ipv6_dualstack_parity(body.get("items"))


@router.post("/network/ipv6-dualstack-raguard-dhcpv6-parity.md", response_class=PlainTextResponse)
async def md_audit_ipv6_parity(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ipv6_dualstack_parity(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
