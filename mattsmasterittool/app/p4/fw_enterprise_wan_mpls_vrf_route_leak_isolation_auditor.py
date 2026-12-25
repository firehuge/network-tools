"""Enterprise MPLS / L3VPN VRF Route-Leak & Carrier-Edge Hardening Auditor.

Evaluates carrier MPLS and L3VPN WAN edges for strict VRF Route-Target import/
export controls, CE-PE BGP TCP-AO/MD5 auth + max-prefix limits, overlay IPsec
encryption across carrier cores, zero unintended cross-VRF leaks, and SIEM
alerting on BGP route-flap or hijacked prefixes.
Aligned with NIST SP 800-53 SC-7 / SC-8 and RFC 7454 (BGP Security).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MPLS_VRF = [
    ("wan_edge", "MPLS / L3VPN WAN edge router or VRF domain name", "text"),
    ("carrier_role", "Role (Primary MPLS CE, Dual-Carrier VRF Hub, Extranet PE)", "text"),
    ("vrf_rt_filter_strict", "VRF Route-Target import/export policies strictly allowlisted", "bool"),
    ("ce_pe_bgp_auth_maxpfx", "CE-PE BGP enforces TCP-AO/MD5 auth and max-prefix thresholds", "bool"),
    ("carrier_overlay_ipsec", "Sensitive enterprise traffic encrypted via IPsec/GETVPN over MPLS", "bool"),
    ("zero_unintended_vrf_leak", "Zero uninspected cross-VRF route leaks bypassing stateful NGFW", "bool"),
    ("bgp_flap_alerts_siem", "BGP neighbor resets and prefix-limit breaches alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified MPLS / VRF route-leak findings", "text"),
]

_DEMO_MPLS = [
    {
        "wan_edge": "dc-hub-mpls-ce01-encrypted",
        "carrier_role": "Dual-Carrier MPLS CE + IPsec Overlay",
        "vrf_rt_filter_strict": True,
        "ce_pe_bgp_auth_maxpfx": True,
        "carrier_overlay_ipsec": True,
        "zero_unintended_vrf_leak": True,
        "bgp_flap_alerts_siem": True,
    },
    {
        "wan_edge": "branch-legacy-cleartext-mpls",
        "carrier_role": "Flat Unencrypted MPLS CE",
        "vrf_rt_filter_strict": False,
        "ce_pe_bgp_auth_maxpfx": False,
        "carrier_overlay_ipsec": False,
        "zero_unintended_vrf_leak": False,
        "bgp_flap_alerts_siem": False,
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


def audit_mpls_vrf_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MPLS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("vrf_rt_filter_strict", False):
            risk += 25
            notes.append("VRF Route-Target import/export lacks strict allowlist filtering")
        if not item.get("ce_pe_bgp_auth_maxpfx", False):
            risk += 20
            notes.append("CE-PE BGP session missing TCP-AO/MD5 auth or max-prefix guard")
        if not item.get("carrier_overlay_ipsec", False):
            risk += 20
            notes.append("Enterprise traffic traverses carrier MPLS in cleartext without IPsec overlay")
        if not item.get("zero_unintended_vrf_leak", False):
            risk += 20
            notes.append("Cross-VRF route leak bypasses stateful firewall inspection")
        if not item.get("bgp_flap_alerts_siem", False):
            risk += 15
            notes.append("BGP neighbor flap and prefix-limit events not sent to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "wan_edge": str(item.get("wan_edge", "unknown")),
            "carrier_role": str(item.get("carrier_role", "unknown")),
            "vrf_rt_filter_strict": bool(item.get("vrf_rt_filter_strict", False)),
            "ce_pe_bgp_auth_maxpfx": bool(item.get("ce_pe_bgp_auth_maxpfx", False)),
            "carrier_overlay_ipsec": bool(item.get("carrier_overlay_ipsec", False)),
            "zero_unintended_vrf_leak": bool(item.get("zero_unintended_vrf_leak", False)),
            "bgp_flap_alerts_siem": bool(item.get("bgp_flap_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wan_mpls_vrf_route_leak_isolation_auditor",
        "standards": ["NIST SP 800-53 SC-7 / SC-8", "RFC 7454 (BGP Security)"],
        "total_edges": len(results),
        "critical_edges": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise MPLS / L3VPN VRF Route-Leak & Carrier-Edge Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **WAN Edges Audited:** {report['total_edges']} ({report['critical_edges']} critical)",
        "",
        "| WAN Edge | Role | RT Strict | BGP Auth | IPsec Overlay | No Leak | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['wan_edge']} | {r['carrier_role']} | "
            f"{'Yes' if r['vrf_rt_filter_strict'] else 'No'} | "
            f"{'Yes' if r['ce_pe_bgp_auth_maxpfx'] else 'No'} | "
            f"{'Yes' if r['carrier_overlay_ipsec'] else 'No'} | "
            f"{'Yes' if r['zero_unintended_vrf_leak'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mpls-l3vpn-vrf-route-leak-isolation/audit")
async def api_audit_mpls_vrf(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mpls_vrf_isolation(body.get("items"))


@router.post("/network/mpls-l3vpn-vrf-route-leak-isolation.md", response_class=PlainTextResponse)
async def md_audit_mpls_vrf(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mpls_vrf_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
