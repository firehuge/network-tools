"""Enterprise DDoS Scrubbing Center, BGP Flowspec, RTBH & Volumetric Resilience Auditor.

Evaluates internet-facing ASNs and edge perimeters (Cloudflare Magic Transit,
Akamai Prolexic, Radware, Arbor/Netscout) for always-on or sub-60s automated
BGP scrubbing diversion, authenticated BGP Flowspec (RFC 8955) & RTBH upstream
communities, edge SYN-cookie/UDP-amp rate-limits, quarterly live DDoS drills,
and SIEM volumetric alerting.
Aligned with CISA DDoS Guidance, NIST SP 800-53 SC-5 & RFC 8955.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DDOS_RESILIENCE = [
    ("edge_asn_perimeter", "Enterprise internet-facing ASN or regional DDoS edge perimeter", "text"),
    ("ddos_mitigation_stack", "DDoS Stack (Cloudflare Magic Transit, Akamai Prolexic, Arbor/Netscout, Radware)", "text"),
    ("always_on_or_sub60s_scrubbing", "Always-on or automated sub-60s BGP diversion to high-capacity scrubbing centers active", "bool"),
    ("bgp_flowspec_rtbh_configured", "Authenticated BGP Flowspec (RFC 8955) and upstream ISP RTBH communities pre-staged", "bool"),
    ("edge_syncookie_udpamp_limits", "Edge firewalls enforce SYN cookies, connection-rate caps and UDP amplification drops", "bool"),
    ("quarterly_ddos_failover_drills", "Quarterly live BGP scrubbing diversion and origin-protection drills verified", "bool"),
    ("volumetric_ddos_telemetry_siem", "NetFlow volumetric spikes, BGP diversion triggers and scrubbing drops stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DDoS scrubbing, BGP Flowspec & volumetric resilience findings", "text"),
]

_DEMO_DDOS = [
    {
        "edge_asn_perimeter": "prod-asn-cloudflare-magic-transit-ha",
        "ddos_mitigation_stack": "Cloudflare Magic Transit Always-On + Upstream RTBH + Quarterly Drills",
        "always_on_or_sub60s_scrubbing": True,
        "bgp_flowspec_rtbh_configured": True,
        "edge_syncookie_udpamp_limits": True,
        "quarterly_ddos_failover_drills": True,
        "volumetric_ddos_telemetry_siem": True,
    },
    {
        "edge_asn_perimeter": "legacy-edge-manual-isp-ticket-only",
        "ddos_mitigation_stack": "Unprotected Edge (No Scrubbing / No Flowspec-RTBH / No SYN-Cookies / Untested)",
        "always_on_or_sub60s_scrubbing": False,
        "bgp_flowspec_rtbh_configured": False,
        "edge_syncookie_udpamp_limits": False,
        "quarterly_ddos_failover_drills": False,
        "volumetric_ddos_telemetry_siem": False,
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


def audit_ddos_bgp_flowspec_scrubbing(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DDOS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("always_on_or_sub60s_scrubbing", False):
            risk += 35
            notes.append("No always-on or automated BGP scrubbing leaves internet circuits vulnerable to instant saturation")
        if not item.get("bgp_flowspec_rtbh_configured", False):
            risk += 20
            notes.append("Missing BGP Flowspec/RTBH communities prevents rapid upstream surgical attack drops")
        if not item.get("edge_syncookie_udpamp_limits", False):
            risk += 20
            notes.append("Missing SYN-cookie and UDP-amplification caps risks state-table exhaustion on edge firewalls")
        if not item.get("quarterly_ddos_failover_drills", False):
            risk += 15
            notes.append("Untested BGP scrubbing runbooks frequently fail under live volumetric attack pressure")
        if not item.get("volumetric_ddos_telemetry_siem", False):
            risk += 10
            notes.append("Volumetric DDoS triggers and scrubbing telemetry not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_asn_perimeter": str(item.get("edge_asn_perimeter", "unknown")),
            "ddos_mitigation_stack": str(item.get("ddos_mitigation_stack", "unknown")),
            "always_on_or_sub60s_scrubbing": bool(item.get("always_on_or_sub60s_scrubbing", False)),
            "bgp_flowspec_rtbh_configured": bool(item.get("bgp_flowspec_rtbh_configured", False)),
            "edge_syncookie_udpamp_limits": bool(item.get("edge_syncookie_udpamp_limits", False)),
            "quarterly_ddos_failover_drills": bool(item.get("quarterly_ddos_failover_drills", False)),
            "volumetric_ddos_telemetry_siem": bool(item.get("volumetric_ddos_telemetry_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ddos_bgp_flowspec_scrubbing_rtbh_volumetric_resilience_auditor",
        "standards": ["CISA DDoS Guidance", "NIST SP 800-53 SC-5", "RFC 8955 BGP Flowspec"],
        "total_perimeters": len(results),
        "critical_perimeters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DDoS Scrubbing Center, BGP Flowspec & Volumetric Resilience Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Edge Perimeters Audited:** {report['total_perimeters']} ({report['critical_perimeters']} critical)",
        "",
        "| Edge Perimeter | DDoS Stack | Scrubbing | Flowspec/RTBH | SYN/UDP Caps | Drills | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_asn_perimeter']} | {r['ddos_mitigation_stack']} | "
            f"{'Yes' if r['always_on_or_sub60s_scrubbing'] else 'No'} | "
            f"{'Yes' if r['bgp_flowspec_rtbh_configured'] else 'No'} | "
            f"{'Yes' if r['edge_syncookie_udpamp_limits'] else 'No'} | "
            f"{'Yes' if r['quarterly_ddos_failover_drills'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ddos-bgp-flowspec-scrubbing-rtbh/audit")
async def api_audit_ddos_scrubbing(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ddos_bgp_flowspec_scrubbing(body.get("items"))


@router.post("/network/ddos-bgp-flowspec-scrubbing-rtbh.md", response_class=PlainTextResponse)
async def md_audit_ddos_scrubbing(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ddos_bgp_flowspec_scrubbing(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
