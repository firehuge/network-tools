"""Enterprise Internet Edge BGP RPKI ROV, IRR, ASPA Route-Leak & Hijack Auditor.

Evaluates internet-peering BGP routers for active RPKI Route Origin Validation
(ROV) dropping Invalid prefixes (RFC 6811), automated IRR/RADB strict prefix &
max-prefix filters, BGP Roles / Only-to-Customer (OTC, RFC 9234) route-leak
prevention, GTSM (RFC 5082) + TCP-AO/MD5 eBGP auth, and SIEM hijack alerting.
Aligned with RFC 6811 RPKI ROV, RFC 9234 BGP Roles & MANRS Enterprise Baseline.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BGP_ROV = [
    ("bgp_edge_asn_domain", "Enterprise internet-edge BGP peering router or Autonomous System (AS) domain", "text"),
    ("bgp_edge_stack", "BGP Edge Stack (Cisco IOS-XR, Juniper MX, Arista EOS + Routinator/StayRTR RPKI)", "text"),
    ("rpki_rov_invalid_drop_active", "RPKI Route Origin Validation (ROV) active with strict drop on Invalid prefixes (RFC 6811)", "bool"),
    ("irr_prefix_maxprefix_filtered", "Automated IRR/RADB prefix-lists and per-peer max-prefix shutdown caps enforced", "bool"),
    ("bgp_roles_otc_leak_prevent", "BGP Roles / Only-to-Customer (RFC 9234) and strict AS-path filters block transit route leaks", "bool"),
    ("gtsm_ttl_tcpao_ebgp_auth_on", "GTSM TTL-Security (RFC 5082) and TCP-AO/MD5 authentication enabled on all eBGP peers", "bool"),
    ("bgp_hijack_rpki_drop_siem", "External BGP hijack monitors, RPKI ROA mismatches and session resets alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified internet-edge BGP RPKI ROV, route-leak & hijack prevention findings", "text"),
]

_DEMO_BGP_ROV = [
    {
        "bgp_edge_asn_domain": "prod-edge-as64512-rpki-rov-manrs",
        "bgp_edge_stack": "Arista EOS + Dual StayRTR RPKI (Drop Invalid + IRR + RFC 9234 OTC + GTSM/TCP-AO)",
        "rpki_rov_invalid_drop_active": True,
        "irr_prefix_maxprefix_filtered": True,
        "bgp_roles_otc_leak_prevent": True,
        "gtsm_ttl_tcpao_ebgp_auth_on": True,
        "bgp_hijack_rpki_drop_siem": True,
    },
    {
        "bgp_edge_asn_domain": "legacy-edge-unfiltered-ebgp-no-rpki",
        "bgp_edge_stack": "Legacy Edge Router (No RPKI ROV / No Max-Prefix / Unauthenticated eBGP / Leak Risk)",
        "rpki_rov_invalid_drop_active": False,
        "irr_prefix_maxprefix_filtered": False,
        "bgp_roles_otc_leak_prevent": False,
        "gtsm_ttl_tcpao_ebgp_auth_on": False,
        "bgp_hijack_rpki_drop_siem": False,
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


def audit_bgp_rpki_rov_aspa_route_leak(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BGP_ROV
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rpki_rov_invalid_drop_active", False):
            risk += 30
            notes.append("Missing RPKI ROV Invalid-drop lets BGP prefix hijacks silently blackhole or intercept enterprise traffic")
        if not item.get("bgp_roles_otc_leak_prevent", False):
            risk += 25
            notes.append("Missing RFC 9234 OTC/AS-path export guards risks turning enterprise edge into an accidental transit leak")
        if not item.get("irr_prefix_maxprefix_filtered", False):
            risk += 20
            notes.append("Unbounded eBGP peering without IRR/max-prefix caps risks full-table memory exhaustion outages")
        if not item.get("gtsm_ttl_tcpao_ebgp_auth_on", False):
            risk += 15
            notes.append("Unauthenticated eBGP without GTSM/TCP-AO is vulnerable to off-path TCP RST & route injection")
        if not item.get("bgp_hijack_rpki_drop_siem", False):
            risk += 10
            notes.append("External BGP hijack detections and ROA-expiry alerts not forwarded to NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "bgp_edge_asn_domain": str(item.get("bgp_edge_asn_domain", "unknown")),
            "bgp_edge_stack": str(item.get("bgp_edge_stack", "unknown")),
            "rpki_rov_invalid_drop_active": bool(item.get("rpki_rov_invalid_drop_active", False)),
            "irr_prefix_maxprefix_filtered": bool(item.get("irr_prefix_maxprefix_filtered", False)),
            "bgp_roles_otc_leak_prevent": bool(item.get("bgp_roles_otc_leak_prevent", False)),
            "gtsm_ttl_tcpao_ebgp_auth_on": bool(item.get("gtsm_ttl_tcpao_ebgp_auth_on", False)),
            "bgp_hijack_rpki_drop_siem": bool(item.get("bgp_hijack_rpki_drop_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bgp_rpki_rov_irr_aspa_route_leak_hijack_auditor",
        "standards": ["RFC 6811 RPKI ROV", "RFC 9234 BGP Roles", "MANRS Enterprise Baseline"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Internet Edge BGP RPKI ROV, IRR, ASPA Route-Leak & Hijack Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **BGP Edge Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| BGP Edge Domain | Stack | RPKI ROV | IRR/MaxPfx | RFC 9234 OTC | GTSM/Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['bgp_edge_asn_domain']} | {r['bgp_edge_stack']} | "
            f"{'Yes' if r['rpki_rov_invalid_drop_active'] else 'No'} | "
            f"{'Yes' if r['irr_prefix_maxprefix_filtered'] else 'No'} | "
            f"{'Yes' if r['bgp_roles_otc_leak_prevent'] else 'No'} | "
            f"{'Yes' if r['gtsm_ttl_tcpao_ebgp_auth_on'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bgp-rpki-rov-aspa-route-leak-sec/audit")
async def api_audit_bgp_rov(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bgp_rpki_rov_aspa_route_leak(body.get("items"))


@router.post("/network/bgp-rpki-rov-aspa-route-leak-sec.md", response_class=PlainTextResponse)
async def md_audit_bgp_rov(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bgp_rpki_rov_aspa_route_leak(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
