"""Enterprise BGP FlowSpec (RFC 8955) & RTBH Edge DDoS Filter Auditor.

Evaluates enterprise border routers for authenticated BGP FlowSpec (RFC 8955/
8956) surgical traffic filtering + upstream-carrier RTBH (RFC 7999) community
support, FlowSpec prefix-origin validation & TCAM max-rule guards, automated
FastNetMon/Kentik/Arbor FlowSpec mitigation triggers, ingress uRPF (RFC 3704)
+ BCP38 anti-spoofing filters, and SIEM FlowSpec/RTBH alerting.
Aligned with RFC 8955 BGP FlowSpec, RFC 7999 Blackhole & BCP 38.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FLOWSPEC_RTBH = [
    ("edge_router_asn_domain", "Enterprise BGP border router & FlowSpec/RTBH edge DDoS domain", "text"),
    ("edge_ddos_filter_stack", "Edge Stack (Juniper MX / Arista / Cisco ASR + Kentik/Arbor/FastNetMon FlowSpec)", "text"),
    ("bgp_flowspec_rfc8955_active", "BGP FlowSpec (RFC 8955) surgical L3/L4 drop/rate-limit rules & upstream RTBH supported", "bool"),
    ("flowspec_origin_val_tcam_cap", "FlowSpec origin-validation & strict TCAM max-rule caps prevent self-inflicted DoS", "bool"),
    ("urpf_bcp38_bogon_filtering", "Strict/loose ingress uRPF (RFC 3704) & BCP38/bogon anti-spoofing enforced on border", "bool"),
    ("auto_telemetry_flowspec_trigger", "Automated NetFlow/IPFIX anomaly engine triggers verified FlowSpec mitigation <15s", "bool"),
    ("flowspec_rtbh_push_siem", "Every FlowSpec rule injection, RTBH blackhole community & TCAM warning alerts SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified BGP FlowSpec (RFC 8955), RTBH & BCP38 edge-filtering findings", "text"),
]

_DEMO_FLOWSPEC = [
    {
        "edge_router_asn_domain": "prod-edge-mx-kentik-flowspec-rtbh",
        "edge_ddos_filter_stack": "Juniper MX + Kentik FlowSpec (RFC 8955 + RFC 7999 RTBH + uRPF/BCP38 + TCAM Guard)",
        "bgp_flowspec_rfc8955_active": True,
        "flowspec_origin_val_tcam_cap": True,
        "urpf_bcp38_bogon_filtering": True,
        "auto_telemetry_flowspec_trigger": True,
        "flowspec_rtbh_push_siem": True,
    },
    {
        "edge_router_asn_domain": "legacy-static-acl-border-no-flowspec",
        "edge_ddos_filter_stack": "Manual Edge Border Routers (No FlowSpec / No RTBH Community / No BCP38 uRPF)",
        "bgp_flowspec_rfc8955_active": False,
        "flowspec_origin_val_tcam_cap": False,
        "urpf_bcp38_bogon_filtering": False,
        "auto_telemetry_flowspec_trigger": False,
        "flowspec_rtbh_push_siem": False,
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


def audit_bgp_flowspec_rtbh_ddos_edge(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FLOWSPEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("bgp_flowspec_rfc8955_active", False):
            risk += 30
            notes.append("Lack of BGP FlowSpec & upstream RTBH forces manual CLI firefighting while edge links saturate")
        if not item.get("urpf_bcp38_bogon_filtering", False):
            risk += 25
            notes.append("Missing BCP38/uRPF bogon filters allow spoofed-source reflection traffic across perimeter links")
        if not item.get("flowspec_origin_val_tcam_cap", False):
            risk += 20
            notes.append("Unvalidated FlowSpec announcements without TCAM caps risk router FIB exhaustion or self-blackholing")
        if not item.get("auto_telemetry_flowspec_trigger", False):
            risk += 15
            notes.append("Manual-only FlowSpec mitigation reacts too slowly to stop short high-volume carpet-bomb DDoS bursts")
        if not item.get("flowspec_rtbh_push_siem", False):
            risk += 10
            notes.append("FlowSpec rule injections and RTBH blackhole announcements not audited in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_router_asn_domain": str(item.get("edge_router_asn_domain", "unknown")),
            "edge_ddos_filter_stack": str(item.get("edge_ddos_filter_stack", "unknown")),
            "bgp_flowspec_rfc8955_active": bool(item.get("bgp_flowspec_rfc8955_active", False)),
            "flowspec_origin_val_tcam_cap": bool(item.get("flowspec_origin_val_tcam_cap", False)),
            "urpf_bcp38_bogon_filtering": bool(item.get("urpf_bcp38_bogon_filtering", False)),
            "auto_telemetry_flowspec_trigger": bool(item.get("auto_telemetry_flowspec_trigger", False)),
            "flowspec_rtbh_push_siem": bool(item.get("flowspec_rtbh_push_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bgp_flowspec_rtbh_automated_ddos_edge_filter_auditor",
        "standards": ["RFC 8955 BGP FlowSpec", "RFC 7999 RTBH Blackhole", "BCP 38 / RFC 3704"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise BGP FlowSpec (RFC 8955) & RTBH Edge DDoS Filter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Edge Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Edge Domain | Stack | FlowSpec/RTBH | Origin/TCAM | uRPF/BCP38 | Auto <15s | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_router_asn_domain']} | {r['edge_ddos_filter_stack']} | "
            f"{'Yes' if r['bgp_flowspec_rfc8955_active'] else 'No'} | "
            f"{'Yes' if r['flowspec_origin_val_tcam_cap'] else 'No'} | "
            f"{'Yes' if r['urpf_bcp38_bogon_filtering'] else 'No'} | "
            f"{'Yes' if r['auto_telemetry_flowspec_trigger'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bgp-flowspec-rtbh-ddos-edge-sec/audit")
async def api_audit_bgp_flowspec(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bgp_flowspec_rtbh_ddos_edge(body.get("items"))


@router.post("/network/bgp-flowspec-rtbh-ddos-edge-sec.md", response_class=PlainTextResponse)
async def md_audit_bgp_flowspec(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bgp_flowspec_rtbh_ddos_edge(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
