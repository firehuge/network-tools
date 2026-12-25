"""Enterprise BGP Peering, IRR/RPKI Prefix-Filter & Flowspec Guardrails Auditor.

Evaluates internet edge BGP routers for RPKI Route Origin Validation (Invalid
drop), automated IRR/PeeringDB max-prefix and AS-SET filters, GTSM TTL security
with TCP-AO/MD5 auth, validated BGP Flowspec scope, and SIEM BMP hijack alerts.
Aligned with MANRS, RFC 7454 (BGP Operations & Security), and NIST SP 800-189.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BGP_PEERING = [
    ("edge_router", "Internet edge BGP router or peering ASN profile", "text"),
    ("router_os", "OS (Cisco IOS-XR, Arista EOS, Juniper Junos, FRRouting/VyOS)", "text"),
    ("rpki_rov_invalid_drop", "RPKI Route Origin Validation (ROV) drops Invalid prefixes on all eBGP peers", "bool"),
    ("irr_max_prefix_filtered", "Automated IRR/PeeringDB prefix-lists + max-prefix teardown active per peer", "bool"),
    ("gtsm_tcp_ao_md5_auth", "eBGP sessions enforce GTSM (TTL security) and TCP-AO/MD5 authentication", "bool"),
    ("flowspec_rtbh_guardrailed", "BGP Flowspec & RTBH rules strictly validated against self-DoS & broad /0", "bool"),
    ("bmp_hijack_alerts_siem", "BMP route-monitoring and prefix-hijack anomalies streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified BGP peering, RPKI & Flowspec security findings", "text"),
]

_DEMO_BGP_PEER = [
    {
        "edge_router": "ixp-edge-rtr01-as64512",
        "router_os": "Arista EOS + RPKI Routinator + BMP",
        "rpki_rov_invalid_drop": True,
        "irr_max_prefix_filtered": True,
        "gtsm_tcp_ao_md5_auth": True,
        "flowspec_rtbh_guardrailed": True,
        "bmp_hijack_alerts_siem": True,
    },
    {
        "edge_router": "legacy-transit-rtr-no-rov",
        "router_os": "Unfiltered eBGP Transit Edge",
        "rpki_rov_invalid_drop": False,
        "irr_max_prefix_filtered": False,
        "gtsm_tcp_ao_md5_auth": False,
        "flowspec_rtbh_guardrailed": False,
        "bmp_hijack_alerts_siem": False,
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


def audit_bgp_peering_flowspec(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BGP_PEER
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rpki_rov_invalid_drop", False):
            risk += 25
            notes.append("Edge eBGP accepts RPKI-Invalid routes (BGP hijack/blackhole exposure)")
        if not item.get("irr_max_prefix_filtered", False):
            risk += 25
            notes.append("Missing IRR prefix-lists or max-prefix limits (route-leak table overflow risk)")
        if not item.get("gtsm_tcp_ao_md5_auth", False):
            risk += 20
            notes.append("eBGP sessions lack GTSM TTL security or TCP-AO/MD5 session authentication")
        if not item.get("flowspec_rtbh_guardrailed", False):
            risk += 15
            notes.append("BGP Flowspec/RTBH lacks validation guardrails against broad self-DoS rules")
        if not item.get("bmp_hijack_alerts_siem", False):
            risk += 15
            notes.append("BMP route telemetry and hijack anomalies not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_router": str(item.get("edge_router", "unknown")),
            "router_os": str(item.get("router_os", "unknown")),
            "rpki_rov_invalid_drop": bool(item.get("rpki_rov_invalid_drop", False)),
            "irr_max_prefix_filtered": bool(item.get("irr_max_prefix_filtered", False)),
            "gtsm_tcp_ao_md5_auth": bool(item.get("gtsm_tcp_ao_md5_auth", False)),
            "flowspec_rtbh_guardrailed": bool(item.get("flowspec_rtbh_guardrailed", False)),
            "bmp_hijack_alerts_siem": bool(item.get("bmp_hijack_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bgp_flowspec_rtbh_peering_filter_auditor",
        "standards": ["MANRS", "RFC 7454", "NIST SP 800-189"],
        "total_routers": len(results),
        "critical_routers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise BGP Peering, IRR/RPKI Prefix-Filter & Flowspec Guardrails Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Edge Routers Audited:** {report['total_routers']} ({report['critical_routers']} critical)",
        "",
        "| Edge Router | OS | RPKI ROV | IRR/MaxPfx | GTSM/Auth | Flowspec | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_router']} | {r['router_os']} | "
            f"{'Yes' if r['rpki_rov_invalid_drop'] else 'No'} | "
            f"{'Yes' if r['irr_max_prefix_filtered'] else 'No'} | "
            f"{'Yes' if r['gtsm_tcp_ao_md5_auth'] else 'No'} | "
            f"{'Yes' if r['flowspec_rtbh_guardrailed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bgp-peering-irr-rpki-flowspec-guard/audit")
async def api_audit_bgp_peering(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bgp_peering_flowspec(body.get("items"))


@router.post("/network/bgp-peering-irr-rpki-flowspec-guard.md", response_class=PlainTextResponse)
async def md_audit_bgp_peering(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bgp_peering_flowspec(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
