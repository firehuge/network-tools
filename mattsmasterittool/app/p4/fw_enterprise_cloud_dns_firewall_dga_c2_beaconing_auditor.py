"""Enterprise Cloud & On-Prem Protective DNS Firewall (DGA / NRD / C2) Auditor.

Evaluates protective DNS platforms (AWS Route 53 DNS Firewall, Infoblox BloxOne,
Cisco Umbrella, Akamai ETP) for Newly Registered Domain (<30d) blocking, DGA and
DNS-tunneling detection, C2 sinkholing with client-IP attribution, forced local
resolver egress rules, and SIEM protective-DNS alerting.
Aligned with NSA/CISA Protective DNS (PDNS) Guidance and NIST SP 800-81.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PDNS_FW = [
    ("dns_resolver_tier", "Protective DNS resolver cluster or VPC DNS Firewall group", "text"),
    ("pdns_platform", "Platform (Infoblox BloxOne, AWS Route 53 DNS FW, Cisco Umbrella, Akamai ETP)", "text"),
    ("nrd_30d_blocked", "Newly Registered Domains (<30 days old) and parked domains blocked", "bool"),
    ("dga_tunneling_detection", "Algorithmic DGA domains and high-entropy DNS tunneling blocked inline", "bool"),
    ("c2_sinkhole_client_ip", "C2/malware hits sinkholed with true internal client-IP attribution", "bool"),
    ("direct_port53_egress_denied", "Perimeter firewall blocks direct UDP/TCP 53 to unauthorized external resolvers", "bool"),
    ("pdns_blocks_streamed_siem", "Protective DNS C2/DGA/NRD block events streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified protective DNS firewall findings", "text"),
]

_DEMO_PDNS = [
    {
        "dns_resolver_tier": "prod-global-pdns-bloxone-r53",
        "pdns_platform": "Infoblox BloxOne Threat Defense + Route 53 DNS FW",
        "nrd_30d_blocked": True,
        "dga_tunneling_detection": True,
        "c2_sinkhole_client_ip": True,
        "direct_port53_egress_denied": True,
        "pdns_blocks_streamed_siem": True,
    },
    {
        "dns_resolver_tier": "branch-unfiltered-8888-dns",
        "pdns_platform": "Direct Public Resolver Egress (No PDNS)",
        "nrd_30d_blocked": False,
        "dga_tunneling_detection": False,
        "c2_sinkhole_client_ip": False,
        "direct_port53_egress_denied": False,
        "pdns_blocks_streamed_siem": False,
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


def audit_protective_dns_firewall(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PDNS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("nrd_30d_blocked", False):
            risk += 20
            notes.append("Newly Registered Domains (<30d) permitted without protective DNS block")
        if not item.get("dga_tunneling_detection", False):
            risk += 25
            notes.append("No DGA or DNS-tunneling entropy inspection on recursive resolvers")
        if not item.get("c2_sinkhole_client_ip", False):
            risk += 20
            notes.append("C2 DNS hits lack sinkholing or lose true client-IP attribution behind NAT")
        if not item.get("direct_port53_egress_denied", False):
            risk += 20
            notes.append("Endpoints can bypass internal PDNS via direct UDP/TCP 53 to external resolvers")
        if not item.get("pdns_blocks_streamed_siem", False):
            risk += 15
            notes.append("Protective DNS C2/DGA block logs not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dns_resolver_tier": str(item.get("dns_resolver_tier", "unknown")),
            "pdns_platform": str(item.get("pdns_platform", "unknown")),
            "nrd_30d_blocked": bool(item.get("nrd_30d_blocked", False)),
            "dga_tunneling_detection": bool(item.get("dga_tunneling_detection", False)),
            "c2_sinkhole_client_ip": bool(item.get("c2_sinkhole_client_ip", False)),
            "direct_port53_egress_denied": bool(item.get("direct_port53_egress_denied", False)),
            "pdns_blocks_streamed_siem": bool(item.get("pdns_blocks_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cloud_dns_firewall_dga_c2_beaconing_auditor",
        "standards": ["NSA/CISA Protective DNS", "NIST SP 800-81"],
        "total_tiers": len(results),
        "critical_tiers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Cloud & On-Prem Protective DNS Firewall (DGA / NRD / C2) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Resolver Tiers Audited:** {report['total_tiers']} ({report['critical_tiers']} critical)",
        "",
        "| Tier | Platform | Block NRD | DGA/Tunnel | C2 Sinkhole | Block Ext 53 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dns_resolver_tier']} | {r['pdns_platform']} | "
            f"{'Yes' if r['nrd_30d_blocked'] else 'No'} | "
            f"{'Yes' if r['dga_tunneling_detection'] else 'No'} | "
            f"{'Yes' if r['c2_sinkhole_client_ip'] else 'No'} | "
            f"{'Yes' if r['direct_port53_egress_denied'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dns-firewall-dga-nrd-c2-beaconing/audit")
async def api_audit_pdns_fw(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_protective_dns_firewall(body.get("items"))


@router.post("/network/dns-firewall-dga-nrd-c2-beaconing.md", response_class=PlainTextResponse)
async def md_audit_pdns_fw(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_protective_dns_firewall(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
