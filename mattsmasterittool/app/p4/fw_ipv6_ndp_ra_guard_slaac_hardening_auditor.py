"""IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard & NDP Hardening) Auditor.

Evaluates campus and data-center L2/L3 switches for IPv6 RA-Guard blocking rogue
Router Advertisements, DHCPv6-Guard on access ports, NDP cache exhaustion rate
limiting, Routing Header Type 0/extension-header filtering, and explicit IPv6
drop rules on IPv4-only VLANs.
Aligned with NIST SP 800-119, RFC 6105, and DISA IPv6 STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IPV6_FHS = [
    ("switch_domain", "Campus or DC L2/L3 switch domain name", "text"),
    ("switch_vendor", "Switch platform (Cisco Catalyst, Arista EOS, Juniper EX)", "text"),
    ("ra_guard_enabled", "IPv6 RA-Guard active on all non-router access ports", "bool"),
    ("dhcpv6_guard_enabled", "DHCPv6-Guard blocks rogue IPv6 DHCP servers on access ports", "bool"),
    ("ndp_cache_rate_limited", "NDP neighbor-discovery cache rate limits prevent DoS exhaustion", "bool"),
    ("ext_header_rh0_dropped", "Deprecated IPv6 RH0 and anomalous extension headers dropped", "bool"),
    ("ipv4_only_vlans_block_v6", "IPv4-only VLANs explicitly drop rogue IPv6 link-local traffic", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IPv6 first-hop security findings", "text"),
]

_DEMO_SWITCHES = [
    {
        "switch_domain": "hq-campus-access-cat9k",
        "switch_vendor": "Cisco Catalyst 9300",
        "ra_guard_enabled": True,
        "dhcpv6_guard_enabled": True,
        "ndp_cache_rate_limited": True,
        "ext_header_rh0_dropped": True,
        "ipv4_only_vlans_block_v6": True,
    },
    {
        "switch_domain": "branch-legacy-l2-closet",
        "switch_vendor": "Unmanaged/Legacy L2 Switch",
        "ra_guard_enabled": False,
        "dhcpv6_guard_enabled": False,
        "ndp_cache_rate_limited": False,
        "ext_header_rh0_dropped": False,
        "ipv4_only_vlans_block_v6": False,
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


def audit_ipv6_ra_guard_ndp(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SWITCHES
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ra_guard_enabled", False):
            risk += 30
            notes.append("Missing IPv6 RA-Guard (rogue Router Advertisement MitM risk)")
        if not item.get("dhcpv6_guard_enabled", False):
            risk += 25
            notes.append("Missing DHCPv6-Guard (mitm6 rogue DNS takeover risk)")
        if not item.get("ndp_cache_rate_limited", False):
            risk += 15
            notes.append("No NDP cache exhaustion rate limiting on SVI/L3 interfaces")
        if not item.get("ext_header_rh0_dropped", False):
            risk += 15
            notes.append("Anomalous IPv6 extension headers not filtered at perimeter")
        if not item.get("ipv4_only_vlans_block_v6", False):
            risk += 15
            notes.append("IPv4-only VLANs allow unmonitored rogue IPv6 traffic")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "switch_domain": str(item.get("switch_domain", "unknown")),
            "switch_vendor": str(item.get("switch_vendor", "unknown")),
            "ra_guard_enabled": bool(item.get("ra_guard_enabled", False)),
            "dhcpv6_guard_enabled": bool(item.get("dhcpv6_guard_enabled", False)),
            "ndp_cache_rate_limited": bool(item.get("ndp_cache_rate_limited", False)),
            "ext_header_rh0_dropped": bool(item.get("ext_header_rh0_dropped", False)),
            "ipv4_only_vlans_block_v6": bool(item.get("ipv4_only_vlans_block_v6", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_ipv6_ndp_ra_guard_slaac_hardening_auditor",
        "standards": ["NIST SP 800-119", "RFC 6105", "DISA IPv6 STIG"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard & NDP) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Switch Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Switch Domain | Vendor | RA-Guard | DHCPv6-Guard | NDP Limit | RH0 Drop | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['switch_domain']} | {r['switch_vendor']} | "
            f"{'Yes' if r['ra_guard_enabled'] else 'No'} | "
            f"{'Yes' if r['dhcpv6_guard_enabled'] else 'No'} | "
            f"{'Yes' if r['ndp_cache_rate_limited'] else 'No'} | "
            f"{'Yes' if r['ext_header_rh0_dropped'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-ra-guard-ndp-hardening/audit")
async def api_audit_ipv6_fhs(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ipv6_ra_guard_ndp(body.get("items"))


@router.post("/network/ipv6-ra-guard-ndp-hardening.md", response_class=PlainTextResponse)
async def md_audit_ipv6_fhs(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ipv6_ra_guard_ndp(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
