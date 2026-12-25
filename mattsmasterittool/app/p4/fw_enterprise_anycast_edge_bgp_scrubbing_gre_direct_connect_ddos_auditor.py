"""Enterprise Anycast Edge DDoS Scrubbing (Magic Transit / Prolexic) & GRE/PNI Auditor.

Evaluates BGP Anycast volumetric DDoS scrubbing deployments (Cloudflare Magic
Transit, Akamai Prolexic, Radware DefensePro) for always-on or sub-30s BGP
auto-diversion, strict origin-IP cloaking & anti-bypass ACLs, redundant clean-
traffic GRE/IPsec/PNI return tunnels with health probes, quarterly live DDoS
diversion drills, and SIEM volumetric-diversion/origin-bypass alerts.
Aligned with CISA DDoS Mitigation Guide & NIST SP 800-53 SC-5.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ANYCAST_DDOS = [
    ("ddos_scrubbing_edge", "Enterprise Anycast BGP DDoS scrubbing edge & return-tunnel domain", "text"),
    ("scrubbing_provider_stack", "Scrubbing Stack (Cloudflare Magic Transit, Akamai Prolexic, Radware + GRE/PNI)", "text"),
    ("always_on_or_sub30s_bgp_divert", "Always-on inline Anycast or automated sub-30s BGP volumetric DDoS diversion active", "bool"),
    ("origin_ip_cloaked_antibypass", "Origin transit routers enforce strict anti-bypass ACLs permitting only scrubbing IPs", "bool"),
    ("redundant_gre_pni_mss_probed", "Redundant dual-POP GRE/IPsec/PNI clean-return tunnels with MSS clamp & active probes", "bool"),
    ("quarterly_ddos_failover_drill", "Live BGP diversion & clean-return failover drills verified quarterly with runbooks", "bool"),
    ("ddos_divert_bypass_siem", "Volumetric BGP diversions, syn-flood drops & origin-bypass attempts alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Anycast DDoS scrubbing & GRE/PNI return-tunnel findings", "text"),
]

_DEMO_DDOS = [
    {
        "ddos_scrubbing_edge": "prod-anycast-magic-transit-dual-pni",
        "scrubbing_provider_stack": "Cloudflare Magic Transit Always-On (Dual PNI/GRE + Anti-Bypass ACL + Qtr Drills)",
        "always_on_or_sub30s_bgp_divert": True,
        "origin_ip_cloaked_antibypass": True,
        "redundant_gre_pni_mss_probed": True,
        "quarterly_ddos_failover_drill": True,
        "ddos_divert_bypass_siem": True,
    },
    {
        "ddos_scrubbing_edge": "legacy-manual-ticket-scrub-open-origin",
        "scrubbing_provider_stack": "On-Demand Manual-Ticket Scrubbing (Exposed Origin IP / Single GRE / Untested)",
        "always_on_or_sub30s_bgp_divert": False,
        "origin_ip_cloaked_antibypass": False,
        "redundant_gre_pni_mss_probed": False,
        "quarterly_ddos_failover_drill": False,
        "ddos_divert_bypass_siem": False,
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


def audit_anycast_ddos_scrubbing_gre_pni(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DDOS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("origin_ip_cloaked_antibypass", False):
            risk += 30
            notes.append("Uncloaked origin IPs without anti-bypass ACLs let attackers saturate upstream links directly around scrubbers")
        if not item.get("always_on_or_sub30s_bgp_divert", False):
            risk += 25
            notes.append("Manual-ticket BGP diversion leaves public portals offline for 15-45 minutes during volumetric floods")
        if not item.get("redundant_gre_pni_mss_probed", False):
            risk += 20
            notes.append("Single unprobed GRE return tunnel without MSS clamping risks MTU blackholing and single-POP outages")
        if not item.get("quarterly_ddos_failover_drill", False):
            risk += 15
            notes.append("Untested BGP diversion routes frequently fail under real attack due to stale LOA/RPKI or asymmetric routing")
        if not item.get("ddos_divert_bypass_siem", False):
            risk += 10
            notes.append("DDoS scrubbing diversions and origin-bypass drops not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ddos_scrubbing_edge": str(item.get("ddos_scrubbing_edge", "unknown")),
            "scrubbing_provider_stack": str(item.get("scrubbing_provider_stack", "unknown")),
            "always_on_or_sub30s_bgp_divert": bool(item.get("always_on_or_sub30s_bgp_divert", False)),
            "origin_ip_cloaked_antibypass": bool(item.get("origin_ip_cloaked_antibypass", False)),
            "redundant_gre_pni_mss_probed": bool(item.get("redundant_gre_pni_mss_probed", False)),
            "quarterly_ddos_failover_drill": bool(item.get("quarterly_ddos_failover_drill", False)),
            "ddos_divert_bypass_siem": bool(item.get("ddos_divert_bypass_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_anycast_edge_bgp_scrubbing_gre_direct_connect_ddos_auditor",
        "standards": ["CISA DDoS Mitigation Guide", "NIST SP 800-53 SC-5"],
        "total_edges": len(results),
        "critical_edges": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Anycast Edge DDoS Scrubbing & GRE/PNI Return-Tunnel Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Scrubbing Edges Audited:** {report['total_edges']} ({report['critical_edges']} critical)",
        "",
        "| Scrubbing Edge | Stack | Always-On/BGP | Anti-Bypass | Dual GRE/PNI | Drills | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ddos_scrubbing_edge']} | {r['scrubbing_provider_stack']} | "
            f"{'Yes' if r['always_on_or_sub30s_bgp_divert'] else 'No'} | "
            f"{'Yes' if r['origin_ip_cloaked_antibypass'] else 'No'} | "
            f"{'Yes' if r['redundant_gre_pni_mss_probed'] else 'No'} | "
            f"{'Yes' if r['quarterly_ddos_failover_drill'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/anycast-ddos-scrubbing-gre-pni-sec/audit")
async def api_audit_anycast_ddos(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_anycast_ddos_scrubbing_gre_pni(body.get("items"))


@router.post("/network/anycast-ddos-scrubbing-gre-pni-sec.md", response_class=PlainTextResponse)
async def md_audit_anycast_ddos(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_anycast_ddos_scrubbing_gre_pni(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
