"""Enterprise IPv6 Dual-Stack Firewall Parity, RA Guard & DHCPv6 Guard Auditor.

Evaluates enterprise firewalls and access switches for strict IPv6/IPv4
security-policy parity (zero shadow allow-any IPv6 rules), First-Hop Security
(RA Guard, DHCPv6 Guard, NDP inspection) defeating mitm6 rogue-RA attacks,
RFC 7112 extension-header/fragmentation drop filters, full IDS/TLS/DNS
inspection on IPv6 & NAT64 egress, and SIEM rogue-RA/tunnel-evasion alerts.
Aligned with NIST SP 800-119 IPv6 Deployment Security & RFC 7112.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IPV6_PARITY = [
    ("ipv6_network_domain", "Enterprise IPv6 dual-stack firewall & access-layer security domain", "text"),
    ("ipv6_enforcement_stack", "IPv6 Stack (PAN-OS/FortiOS Dual-Stack + Cisco/Aruba FHS RA Guard + DHCPv6 Guard)", "text"),
    ("ipv4_ipv6_policy_parity", "Firewall ACLs, IDS/IPS, URL filtering & TLS inspection enforce 100% IPv6/IPv4 parity", "bool"),
    ("fhs_ra_guard_dhcpv6_guard", "First-Hop Security (RA Guard, DHCPv6 Guard & NDP inspection) blocks rogue mitm6 RAs", "bool"),
    ("rfc7112_ext_header_filter", "IPv6 extension-header chain, RH0 & atomic-fragment evasion drops enforced at edge", "bool"),
    ("teredo_6to4_tunnel_blocked", "Unsanctioned IPv6 transition tunnels (Teredo, 6to4, ISATAP) blocked on perimeter FWs", "bool"),
    ("rogue_ra_ipv6_siem_alerts", "Rogue Router Advertisements, NDP floods & IPv6 policy-bypass spikes alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IPv6 dual-stack firewall parity & First-Hop Security findings", "text"),
]

_DEMO_IPV6 = [
    {
        "ipv6_network_domain": "prod-dualstack-fw-fhs-raguard-parity",
        "ipv6_enforcement_stack": "PAN-OS 11 Dual-Stack + Catalyst FHS (RA/DHCPv6 Guard + RFC 7112 + No Teredo)",
        "ipv4_ipv6_policy_parity": True,
        "fhs_ra_guard_dhcpv6_guard": True,
        "rfc7112_ext_header_filter": True,
        "teredo_6to4_tunnel_blocked": True,
        "rogue_ra_ipv6_siem_alerts": True,
    },
    {
        "ipv6_network_domain": "legacy-ipv4-only-blind-mitm6-exposed",
        "ipv6_enforcement_stack": "IPv4-Only Firewall Policy (No RA Guard / Uninspected Link-Local IPv6 / Open Teredo)",
        "ipv4_ipv6_policy_parity": False,
        "fhs_ra_guard_dhcpv6_guard": False,
        "rfc7112_ext_header_filter": False,
        "teredo_6to4_tunnel_blocked": False,
        "rogue_ra_ipv6_siem_alerts": False,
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


def audit_ipv6_dualstack_ra_guard_parity(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IPV6
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("fhs_ra_guard_dhcpv6_guard", False):
            risk += 30
            notes.append("Missing RA Guard & DHCPv6 Guard enables trivial mitm6 AD NTLM-relay takeover on Windows endpoints")
        if not item.get("ipv4_ipv6_policy_parity", False):
            risk += 25
            notes.append("IPv6 firewall/IDS policy lag creates shadow uninspected egress and lateral-movement paths")
        if not item.get("teredo_6to4_tunnel_blocked", False):
            risk += 20
            notes.append("Unblocked Teredo/6to4/ISATAP tunnels let malware bypass IPv4 perimeter proxies and firewalls")
        if not item.get("rfc7112_ext_header_filter", False):
            risk += 15
            notes.append("Unfiltered IPv6 extension headers & overlapping fragments allow stateless ACL/IDS evasion")
        if not item.get("rogue_ra_ipv6_siem_alerts", False):
            risk += 10
            notes.append("Rogue IPv6 RA drops and NDP-spoof alerts not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ipv6_network_domain": str(item.get("ipv6_network_domain", "unknown")),
            "ipv6_enforcement_stack": str(item.get("ipv6_enforcement_stack", "unknown")),
            "ipv4_ipv6_policy_parity": bool(item.get("ipv4_ipv6_policy_parity", False)),
            "fhs_ra_guard_dhcpv6_guard": bool(item.get("fhs_ra_guard_dhcpv6_guard", False)),
            "rfc7112_ext_header_filter": bool(item.get("rfc7112_ext_header_filter", False)),
            "teredo_6to4_tunnel_blocked": bool(item.get("teredo_6to4_tunnel_blocked", False)),
            "rogue_ra_ipv6_siem_alerts": bool(item.get("rogue_ra_ipv6_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ipv6_dualstack_ndp_ra_guard_dhcpv6_parity_auditor",
        "standards": ["NIST SP 800-119 IPv6 Security", "RFC 7112 IPv6 Header Chain"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IPv6 Dual-Stack Firewall Parity, RA Guard & DHCPv6 Guard Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IPv6 Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| IPv6 Domain | Stack | Parity | FHS RA/DHCPv6 | RFC 7112 | No Tunnels | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ipv6_network_domain']} | {r['ipv6_enforcement_stack']} | "
            f"{'Yes' if r['ipv4_ipv6_policy_parity'] else 'No'} | "
            f"{'Yes' if r['fhs_ra_guard_dhcpv6_guard'] else 'No'} | "
            f"{'Yes' if r['rfc7112_ext_header_filter'] else 'No'} | "
            f"{'Yes' if r['teredo_6to4_tunnel_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-dualstack-ra-guard-parity-sec/audit")
async def api_audit_ipv6_parity(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ipv6_dualstack_ra_guard_parity(body.get("items"))


@router.post("/network/ipv6-dualstack-ra-guard-parity-sec.md", response_class=PlainTextResponse)
async def md_audit_ipv6_parity(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ipv6_dualstack_ra_guard_parity(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
