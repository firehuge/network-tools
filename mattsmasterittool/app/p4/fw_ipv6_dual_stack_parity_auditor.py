"""IPv6 Dual-Stack Firewall Policy Parity & RA-Guard Auditor.

Audits dual-stack enterprise interfaces against NIST SP 800-119 and RFC 6105
for IPv6 security blind spots:
- IPv4 ACL enforced while IPv6 lacks equivalent policy parity
- Missing Router Advertisement Guard (RA-Guard) & DHCPv6-Guard
- Missing Neighbor Discovery (NDP) inspection
- Unblocked 6to4/Teredo/ISATAP transition tunnels bypassing perimeter inspection.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IPV6_PARITY = [
    ("interfaces_evaluated", "Total dual-stack interfaces audited", "int"),
    ("ipv6_parity_score", "IPv6 dual-stack policy parity & L2 defense score (0-100)", "int"),
    ("parity_gap_interfaces", "Interfaces with IPv4 ACLs but missing IPv6 policy parity", "int"),
    ("missing_ra_dhcpv6_guard", "Interfaces lacking RA-Guard or DHCPv6-Guard", "int"),
    ("unblocked_transition_tunnels", "Interfaces allowing uninspected 6to4/Teredo transition tunnels", "int"),
    ("ipv6_compliant", "True when score >= 85 and zero IPv6 policy parity gaps", "bool"),
]


def audit_ipv6_dual_stack_parity(interfaces: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(interfaces or [])
    findings: list[dict[str, Any]] = []
    parity_gaps = 0
    no_ra = 0
    tunnels = 0
    penalties = 0

    for iface in items:
        name = str(iface.get("name", "unnamed-iface"))
        v4_acl = bool(iface.get("ipv4_acl_present", True))
        v6_par = bool(iface.get("ipv6_acl_parity", False))
        ra_g = bool(iface.get("ra_guard_enabled", False))
        dhcp6_g = bool(iface.get("dhcpv6_guard_enabled", False))
        ndp = bool(iface.get("ndp_inspection_enabled", False))
        blk_tun = bool(iface.get("ipv6_tunnel_blocked", False))

        issues: list[str] = []
        sev = "low"

        if v4_acl and not v6_par:
            parity_gaps += 1
            penalties += 35
            sev = "critical"
            issues.append("IPv4 ACL exists but IPv6 policy parity is missing (dual-stack bypass)")
        if not blk_tun:
            tunnels += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("IPv6 transition tunnels (6to4/Teredo/ISATAP) not blocked at perimeter")
        if not ra_g or not dhcp6_g:
            no_ra += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("RA-Guard (RFC 6105) and/or DHCPv6-Guard disabled")
        if not ndp:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("IPv6 NDP inspection not enabled")

        if issues:
            findings.append({"interface": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "interfaces_evaluated": len(items),
        "ipv6_parity_score": score,
        "parity_gap_interfaces": parity_gaps,
        "missing_ra_dhcpv6_guard": no_ra,
        "unblocked_transition_tunnels": tunnels,
        "ipv6_compliant": score >= 85 and parity_gaps == 0,
        "findings": findings,
    }


def render_ipv6_parity_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# IPv6 Dual-Stack Firewall Policy Parity & RA-Guard Audit",
        f"- **Interfaces Audited:** `{res['interfaces_evaluated']}` | **Parity Score:** `{res['ipv6_parity_score']}/100` (Compliant: `{res['ipv6_compliant']}`)",
        f"- **Parity Gaps:** `{res['parity_gap_interfaces']}` | **Missing RA/DHCPv6 Guard:** `{res['missing_ra_dhcpv6_guard']}` | **Unblocked Tunnels:** `{res['unblocked_transition_tunnels']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['interface']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ipv6-dual-stack-parity/audit")
async def api_audit_ipv6_parity(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ipv6_dual_stack_parity(body.get("interfaces"))
    return JSONResponse(res)


@router.post("/network/ipv6-dual-stack-parity/audit.md")
async def ui_audit_ipv6_parity_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ipv6_dual_stack_parity(body.get("interfaces"))
    return PlainTextResponse(render_ipv6_parity_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
