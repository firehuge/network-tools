"""Enterprise DDoS Volumetric Scrubbing, BGP RTBH & FlowSpec Mitigation Auditor.

Evaluates enterprise internet edges (Cloudflare Magic Transit, Akamai Prolexic,
Radware DefensePro, Arbor TMS) for always-on or sub-2-minute BGP auto-diversion,
BGP RTBH & FlowSpec mitigation, SYN/UDP amplification edge protection, quarterly
diversion drills, and SIEM volumetric-attack telemetry.
Aligned with NIST SP 800-53 SC-5 and CISA DDoS Quick Guide.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DDOS_SCRUB = [
    ("edge_asn_zone", "Enterprise internet edge ASN or public prefix cohort", "text"),
    ("ddos_platform", "DDoS Mitigation Stack (Magic Transit, Prolexic, Arbor TMS, Radware)", "text"),
    ("auto_bgp_scrubbing_under_2m", "Always-on or automated BGP scrubbing diversion engages under 2 minutes", "bool"),
    ("bgp_rtbh_flowspec_configured", "Upstream ISP BGP RTBH & FlowSpec mitigation communities pre-staged", "bool"),
    ("syn_cookie_udp_amp_edge_guard", "Edge firewalls enforce SYN cookies, UDP-amp rate limits & origin-IP hiding", "bool"),
    ("diversion_drill_tested_90d", "Live DDoS BGP diversion / scrubbing failover drill tested within 90 days", "bool"),
    ("volumetric_alerts_siem", "Packet-flood anomalies and BGP diversion state changes streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DDoS scrubbing, BGP RTBH & FlowSpec findings", "text"),
]

_DEMO_DDOS = [
    {
        "edge_asn_zone": "prod-as64512-magic-transit-edge",
        "ddos_platform": "Cloudflare Magic Transit Always-On + ISP BGP FlowSpec",
        "auto_bgp_scrubbing_under_2m": True,
        "bgp_rtbh_flowspec_configured": True,
        "syn_cookie_udp_amp_edge_guard": True,
        "diversion_drill_tested_90d": True,
        "volumetric_alerts_siem": True,
    },
    {
        "edge_asn_zone": "exposed-direct-isp-no-scrubbing",
        "ddos_platform": "Direct 1G ISP Edge (No Scrubbing Center / Exposed Origin IPs)",
        "auto_bgp_scrubbing_under_2m": False,
        "bgp_rtbh_flowspec_configured": False,
        "syn_cookie_udp_amp_edge_guard": False,
        "diversion_drill_tested_90d": False,
        "volumetric_alerts_siem": False,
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


def audit_ddos_scrubbing_rtbh_flowspec(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DDOS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("auto_bgp_scrubbing_under_2m", False):
            risk += 30
            notes.append("No always-on or automated BGP DDoS scrubbing diversion under 2 minutes")
        if not item.get("syn_cookie_udp_amp_edge_guard", False):
            risk += 25
            notes.append("Missing edge SYN-cookie / UDP-amplification guards or origin IPs exposed directly")
        if not item.get("bgp_rtbh_flowspec_configured", False):
            risk += 20
            notes.append("Upstream ISP BGP RTBH and FlowSpec mitigation communities not pre-staged")
        if not item.get("diversion_drill_tested_90d", False):
            risk += 15
            notes.append("DDoS BGP diversion drill not verified in last 90 days")
        if not item.get("volumetric_alerts_siem", False):
            risk += 10
            notes.append("DDoS volumetric spikes and diversion alerts not integrated with SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_asn_zone": str(item.get("edge_asn_zone", "unknown")),
            "ddos_platform": str(item.get("ddos_platform", "unknown")),
            "auto_bgp_scrubbing_under_2m": bool(item.get("auto_bgp_scrubbing_under_2m", False)),
            "bgp_rtbh_flowspec_configured": bool(item.get("bgp_rtbh_flowspec_configured", False)),
            "syn_cookie_udp_amp_edge_guard": bool(item.get("syn_cookie_udp_amp_edge_guard", False)),
            "diversion_drill_tested_90d": bool(item.get("diversion_drill_tested_90d", False)),
            "volumetric_alerts_siem": bool(item.get("volumetric_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ddos_volumetric_bgp_scrubbing_rtbh_flowspec_auditor",
        "standards": ["NIST SP 800-53 SC-5", "CISA DDoS Quick Guide"],
        "total_edges": len(results),
        "critical_edges": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DDoS Volumetric Scrubbing, BGP RTBH & FlowSpec Mitigation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Internet Edges Audited:** {report['total_edges']} ({report['critical_edges']} critical)",
        "",
        "| Edge ASN Zone | DDoS Stack | Scrub <2m | RTBH/Flow | SYN/UDP | 90d Drill | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_asn_zone']} | {r['ddos_platform']} | "
            f"{'Yes' if r['auto_bgp_scrubbing_under_2m'] else 'No'} | "
            f"{'Yes' if r['bgp_rtbh_flowspec_configured'] else 'No'} | "
            f"{'Yes' if r['syn_cookie_udp_amp_edge_guard'] else 'No'} | "
            f"{'Yes' if r['diversion_drill_tested_90d'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ddos-scrubbing-rtbh-flowspec/audit")
async def api_audit_ddos_scrub(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ddos_scrubbing_rtbh_flowspec(body.get("items"))


@router.post("/network/ddos-scrubbing-rtbh-flowspec.md", response_class=PlainTextResponse)
async def md_audit_ddos_scrub(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ddos_scrubbing_rtbh_flowspec(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
