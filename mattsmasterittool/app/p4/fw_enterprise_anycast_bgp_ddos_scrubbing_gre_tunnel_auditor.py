"""Enterprise Anycast BGP DDoS Scrubbing & GRE Clean-Pipe Return Auditor.

Evaluates volumetric and L7 DDoS scrubbing architectures for auto-mitigation BGP
diversion, origin-IP cloaking (edge ACL blocks direct bypass), redundant clean-pipe
GRE/IPsec tunnels with MSS clamping, RPKI ROA alignment, and SIEM attack telemetry.
Aligned with NIST SP 800-53 SC-5 and CISA DDoS Resilience Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DDOS_SCRUB = [
    ("edge_prefix", "Protected public prefix or edge ASN profile", "text"),
    ("scrubbing_provider", "Provider (Cloudflare Magic Transit, Akamai Prolexic, Radware, Arbor)", "text"),
    ("always_on_or_auto_bgp", "Always-on scrubbing or <60s automated BGP/Flowspec diversion active", "bool"),
    ("origin_ip_bypass_blocked", "Edge router ACLs drop non-scrubbing direct-to-origin bypass traffic", "bool"),
    ("gre_ipsec_redundant_mss", "Dual-PoP clean-pipe GRE/IPsec return tunnels enforce MSS/MTU clamping", "bool"),
    ("rpki_loa_scrubbing_aligned", "RPKI ROAs and provider LOAs authorize scrubbing-center ASN announcements", "bool"),
    ("ddos_telemetry_siem", "Scrubbing mitigation triggers, drop volumes and BGP events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Anycast BGP DDoS scrubbing findings", "text"),
]

_DEMO_DDOS = [
    {
        "edge_prefix": "198.51.100.0/24-prod-edge",
        "scrubbing_provider": "Cloudflare Magic Transit + Dual GRE",
        "always_on_or_auto_bgp": True,
        "origin_ip_bypass_blocked": True,
        "gre_ipsec_redundant_mss": True,
        "rpki_loa_scrubbing_aligned": True,
        "ddos_telemetry_siem": True,
    },
    {
        "edge_prefix": "203.0.113.0/24-legacy-isp",
        "scrubbing_provider": "Manual On-Call ISP RTBH Only",
        "always_on_or_auto_bgp": False,
        "origin_ip_bypass_blocked": False,
        "gre_ipsec_redundant_mss": False,
        "rpki_loa_scrubbing_aligned": False,
        "ddos_telemetry_siem": False,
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


def audit_anycast_ddos_scrubbing(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DDOS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("always_on_or_auto_bgp", False):
            risk += 25
            notes.append("No always-on or automated BGP scrubbing diversion (manual RTBH outage risk)")
        if not item.get("origin_ip_bypass_blocked", False):
            risk += 25
            notes.append("Origin edge routers accept direct internet traffic bypassing DDoS scrubbers")
        if not item.get("gre_ipsec_redundant_mss", False):
            risk += 20
            notes.append("Clean-pipe GRE/IPsec return lacks dual-PoP redundancy or MSS clamping")
        if not item.get("rpki_loa_scrubbing_aligned", False):
            risk += 15
            notes.append("RPKI ROA missing or mismatched for scrubbing-center ASN announcement")
        if not item.get("ddos_telemetry_siem", False):
            risk += 15
            notes.append("DDoS scrubbing triggers and attack telemetry not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_prefix": str(item.get("edge_prefix", "unknown")),
            "scrubbing_provider": str(item.get("scrubbing_provider", "unknown")),
            "always_on_or_auto_bgp": bool(item.get("always_on_or_auto_bgp", False)),
            "origin_ip_bypass_blocked": bool(item.get("origin_ip_bypass_blocked", False)),
            "gre_ipsec_redundant_mss": bool(item.get("gre_ipsec_redundant_mss", False)),
            "rpki_loa_scrubbing_aligned": bool(item.get("rpki_loa_scrubbing_aligned", False)),
            "ddos_telemetry_siem": bool(item.get("ddos_telemetry_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_anycast_bgp_ddos_scrubbing_gre_tunnel_auditor",
        "standards": ["NIST SP 800-53 SC-5", "CISA DDoS Resilience Guidance"],
        "total_prefixes": len(results),
        "critical_prefixes": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Anycast BGP DDoS Scrubbing & GRE Clean-Pipe Return Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Protected Prefixes Audited:** {report['total_prefixes']} ({report['critical_prefixes']} critical)",
        "",
        "| Prefix | Provider | Auto BGP | Block Bypass | Dual GRE | RPKI ROA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_prefix']} | {r['scrubbing_provider']} | "
            f"{'Yes' if r['always_on_or_auto_bgp'] else 'No'} | "
            f"{'Yes' if r['origin_ip_bypass_blocked'] else 'No'} | "
            f"{'Yes' if r['gre_ipsec_redundant_mss'] else 'No'} | "
            f"{'Yes' if r['rpki_loa_scrubbing_aligned'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/anycast-ddos-scrubbing-gre-return/audit")
async def api_audit_ddos_scrub(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_anycast_ddos_scrubbing(body.get("items"))


@router.post("/network/anycast-ddos-scrubbing-gre-return.md", response_class=PlainTextResponse)
async def md_audit_ddos_scrub(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_anycast_ddos_scrubbing(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
