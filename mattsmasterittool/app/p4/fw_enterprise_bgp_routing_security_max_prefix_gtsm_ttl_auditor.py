"""Enterprise Edge BGP Session Hardening (Max-Prefix, GTSM TTL & Bogon) Auditor.

Evaluates internet-edge BGP routers (Cisco IOS-XE/XR, Arista EOS, Juniper Junos,
VyOS, FRR) for per-peer maximum-prefix limits, RFC 5082 GTSM TTL-security,
inbound/outbound RFC 1918 & full-bogon filtering, AS-PATH length & private-ASN
stripping, and SIEM BGP-flap/prefix-limit alerting.
Aligned with RFC 7454 (BGP Ops Security), RFC 5082 (GTSM), and MANRS.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BGP_EDGE = [
    ("edge_router", "Internet-edge BGP border router or peering group", "text"),
    ("router_os", "Router OS (Cisco IOS-XR, Arista EOS, Juniper Junos, VyOS/FRR)", "text"),
    ("max_prefix_limit_enforced", "Every eBGP neighbor enforces strict maximum-prefix cap with warning/shutdown", "bool"),
    ("gtsm_ttl_security_enabled", "RFC 5082 GTSM TTL-security (hops=1) enabled on directly connected eBGP peers", "bool"),
    ("bogon_and_martian_filtered", "Inbound & outbound prefix-lists filter full bogons, martians and own prefixes", "bool"),
    ("as_path_len_private_asn_clean", "Max AS-PATH length capped and private ASNs stripped on external announcements", "bool"),
    ("bgp_flaps_prefix_alerts_siem", "BGP session resets, max-prefix trips and route-leak alarms streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified edge BGP max-prefix, GTSM & bogon-filtering findings", "text"),
]

_DEMO_BGP = [
    {
        "edge_router": "iad-edge-rtr-01-isp-peering",
        "router_os": "Arista EOS 4.32 + MANRS Full Bogon & GTSM",
        "max_prefix_limit_enforced": True,
        "gtsm_ttl_security_enabled": True,
        "bogon_and_martian_filtered": True,
        "as_path_len_private_asn_clean": True,
        "bgp_flaps_prefix_alerts_siem": True,
    },
    {
        "edge_router": "branch-unfiltered-ebgp-peer",
        "router_os": "Default eBGP (No Max-Prefix / No Bogon Filter / No GTSM)",
        "max_prefix_limit_enforced": False,
        "gtsm_ttl_security_enabled": False,
        "bogon_and_martian_filtered": False,
        "as_path_len_private_asn_clean": False,
        "bgp_flaps_prefix_alerts_siem": False,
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


def audit_edge_bgp_maxprefix_gtsm(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BGP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("max_prefix_limit_enforced", False):
            risk += 25
            notes.append("Missing eBGP maximum-prefix cap (peer route leak can crash router FIB memory)")
        if not item.get("bogon_and_martian_filtered", False):
            risk += 25
            notes.append("Missing inbound/outbound bogon & martian prefix filters (MANRS violation)")
        if not item.get("gtsm_ttl_security_enabled", False):
            risk += 20
            notes.append("RFC 5082 GTSM TTL-security disabled (vulnerable to remote TCP RST/DoS injection)")
        if not item.get("as_path_len_private_asn_clean", False):
            risk += 15
            notes.append("No AS-PATH length cap or private-ASN stripping on external announcements")
        if not item.get("bgp_flaps_prefix_alerts_siem", False):
            risk += 15
            notes.append("BGP session resets and max-prefix violations not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_router": str(item.get("edge_router", "unknown")),
            "router_os": str(item.get("router_os", "unknown")),
            "max_prefix_limit_enforced": bool(item.get("max_prefix_limit_enforced", False)),
            "gtsm_ttl_security_enabled": bool(item.get("gtsm_ttl_security_enabled", False)),
            "bogon_and_martian_filtered": bool(item.get("bogon_and_martian_filtered", False)),
            "as_path_len_private_asn_clean": bool(item.get("as_path_len_private_asn_clean", False)),
            "bgp_flaps_prefix_alerts_siem": bool(item.get("bgp_flaps_prefix_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bgp_routing_security_max_prefix_gtsm_ttl_auditor",
        "standards": ["RFC 7454 (BGP Ops Security)", "RFC 5082 (GTSM)", "MANRS"],
        "total_routers": len(results),
        "critical_routers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Edge BGP Session Hardening (Max-Prefix, GTSM TTL & Bogon) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Edge Routers Audited:** {report['total_routers']} ({report['critical_routers']} critical)",
        "",
        "| Edge Router | Router OS | Max-Prefix | GTSM TTL | Bogon Filter | AS-Path Clean | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_router']} | {r['router_os']} | "
            f"{'Yes' if r['max_prefix_limit_enforced'] else 'No'} | "
            f"{'Yes' if r['gtsm_ttl_security_enabled'] else 'No'} | "
            f"{'Yes' if r['bogon_and_martian_filtered'] else 'No'} | "
            f"{'Yes' if r['as_path_len_private_asn_clean'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/edge-bgp-maxprefix-gtsm-bogon/audit")
async def api_audit_edge_bgp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_edge_bgp_maxprefix_gtsm(body.get("items"))


@router.post("/network/edge-bgp-maxprefix-gtsm-bogon.md", response_class=PlainTextResponse)
async def md_audit_edge_bgp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_edge_bgp_maxprefix_gtsm(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
