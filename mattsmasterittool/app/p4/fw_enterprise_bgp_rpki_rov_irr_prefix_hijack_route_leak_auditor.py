"""Enterprise Internet Edge BGP RPKI ROV, ROA Signing & Anti-Route-Leak Auditor.

Evaluates internet edge BGP routers (Cisco IOS-XR/XE, Juniper MX, Arista,
VyOS/FRR) for RPKI ROAs covering 100% of owned IPv4/IPv6 prefixes, RPKI Route
Origin Validation (ROV) dropping INVALID announcements, RFC 9234 BGP Roles /
strict AS-path filters blocking transit route leaks, GTSM + TCP-AO/MD5 eBGP
session auth, and SIEM BGP-hijack/RPKI-drop alerting.
Aligned with MANRS, RFC 6811 (RPKI ROV), RFC 9234 & NIST SP 800-189.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BGP_RPKI = [
    ("bgp_edge_asn_router", "Enterprise internet edge BGP router or ASN peering cohort", "text"),
    ("router_os", "Edge Router OS (Cisco IOS-XR, Juniper Junos MX, Arista EOS, VyOS/FRR)", "text"),
    ("rpki_roa_signed_all_prefixes", "100% of owned public IPv4/IPv6 PI prefixes have valid RPKI ROAs published", "bool"),
    ("rpki_rov_drops_invalid", "Edge BGP routers run redundant RTR validators and drop RPKI INVALID routes", "bool"),
    ("rfc9234_route_leak_filtered", "Strict outbound prefix-lists, max-prefix limits & RFC 9234 OTC prevent route leaks", "bool"),
    ("ebgp_gtsm_tcpao_md5_auth", "All eBGP peering sessions enforce GTSM (RFC 5082 TTL-security) + TCP-AO/MD5", "bool"),
    ("bgp_hijack_rpki_alerts_siem", "External BGP hijack monitors, RPKI validator drops & session flaps alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified BGP RPKI ROV, ROA & route-leak protection findings", "text"),
]

_DEMO_BGP_RPKI = [
    {
        "bgp_edge_asn_router": "dc1-edge-as64512-rpki-rov-01",
        "router_os": "Arista EOS + Routinator RTR (ROAs Signed + ROV Drop-Invalid + RFC 9234)",
        "rpki_roa_signed_all_prefixes": True,
        "rpki_rov_drops_invalid": True,
        "rfc9234_route_leak_filtered": True,
        "ebgp_gtsm_tcpao_md5_auth": True,
        "bgp_hijack_rpki_alerts_siem": True,
    },
    {
        "bgp_edge_asn_router": "colo-legacy-ebgp-no-rpki-no-filter",
        "router_os": "Legacy Edge Router (No RPKI ROAs / Accepts Invalid / Unfiltered Transit)",
        "rpki_roa_signed_all_prefixes": False,
        "rpki_rov_drops_invalid": False,
        "rfc9234_route_leak_filtered": False,
        "ebgp_gtsm_tcpao_md5_auth": False,
        "bgp_hijack_rpki_alerts_siem": False,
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


def audit_bgp_rpki_rov_route_leak(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BGP_RPKI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rpki_roa_signed_all_prefixes", False):
            risk += 25
            notes.append("Owned public IP blocks lack RPKI ROAs leaving org vulnerable to BGP prefix hijacking")
        if not item.get("rpki_rov_drops_invalid", False):
            risk += 25
            notes.append("Edge BGP accepts RPKI INVALID routes instead of dropping hijacked third-party prefixes")
        if not item.get("rfc9234_route_leak_filtered", False):
            risk += 25
            notes.append("Missing strict prefix-lists/max-prefix/OTC risks leaking ISP routes as accidental transit")
        if not item.get("ebgp_gtsm_tcpao_md5_auth", False):
            risk += 15
            notes.append("Unauthenticated eBGP sessions without GTSM risk TCP-RST DoS or spoofed updates")
        if not item.get("bgp_hijack_rpki_alerts_siem", False):
            risk += 10
            notes.append("BGP hijack monitoring and RPKI RTR validator disconnects not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "bgp_edge_asn_router": str(item.get("bgp_edge_asn_router", "unknown")),
            "router_os": str(item.get("router_os", "unknown")),
            "rpki_roa_signed_all_prefixes": bool(item.get("rpki_roa_signed_all_prefixes", False)),
            "rpki_rov_drops_invalid": bool(item.get("rpki_rov_drops_invalid", False)),
            "rfc9234_route_leak_filtered": bool(item.get("rfc9234_route_leak_filtered", False)),
            "ebgp_gtsm_tcpao_md5_auth": bool(item.get("ebgp_gtsm_tcpao_md5_auth", False)),
            "bgp_hijack_rpki_alerts_siem": bool(item.get("bgp_hijack_rpki_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bgp_rpki_rov_irr_prefix_hijack_route_leak_auditor",
        "standards": ["MANRS / RFC 6811 (RPKI ROV)", "RFC 9234 (BGP Roles)", "NIST SP 800-189"],
        "total_routers": len(results),
        "critical_routers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Internet Edge BGP RPKI ROV, ROA Signing & Anti-Route-Leak Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **BGP Edge Routers Audited:** {report['total_routers']} ({report['critical_routers']} critical)",
        "",
        "| Edge Router | Router OS | ROAs Signed | ROV Drop | Leak Filter | GTSM+Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['bgp_edge_asn_router']} | {r['router_os']} | "
            f"{'Yes' if r['rpki_roa_signed_all_prefixes'] else 'No'} | "
            f"{'Yes' if r['rpki_rov_drops_invalid'] else 'No'} | "
            f"{'Yes' if r['rfc9234_route_leak_filtered'] else 'No'} | "
            f"{'Yes' if r['ebgp_gtsm_tcpao_md5_auth'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bgp-rpki-rov-roa-route-leak/audit")
async def api_audit_bgp_rpki(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bgp_rpki_rov_route_leak(body.get("items"))


@router.post("/network/bgp-rpki-rov-roa-route-leak.md", response_class=PlainTextResponse)
async def md_audit_bgp_rpki(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bgp_rpki_rov_route_leak(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
