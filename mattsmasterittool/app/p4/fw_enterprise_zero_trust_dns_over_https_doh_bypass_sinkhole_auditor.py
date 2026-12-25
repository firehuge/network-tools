"""Enterprise DoH / DoT Bypass Prevention, Internal Resolver Pinning & Sinkhole Auditor.

Evaluates enterprise perimeters for blocking unauthorized public DNS-over-HTTPS
(DoH) and DNS-over-TLS (DoT TCP/853) endpoints, pinning 100% of endpoint DNS to
protective internal resolvers (blocking direct port-53 egress), malware/C2
sinkhole IP attribution, and SIEM DoH-bypass alerting.
Aligned with NSA/CISA Protective DNS (PDNS) Guidance and NIST SP 800-81-2.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DOH_BYPASS = [
    ("egress_zone", "Enterprise egress firewall or protective-DNS zone", "text"),
    ("pdns_stack", "Protective DNS Stack (Infoblox BloxOne, Cisco Umbrella, Cloudflare Gateway, PAN-OS)", "text"),
    ("public_doh_dot_blocked", "Unauthorized public DoH endpoints & DoT (TCP/853) blocked at NGFW/SWG", "bool"),
    ("direct_port53_egress_denied", "Direct endpoint UDP/TCP 53 internet egress denied (pinned to internal resolvers)", "bool"),
    ("c2_malware_sinkhole_active", "Malicious/C2 domains redirected to internal sinkhole IP for infected-host ID", "bool"),
    ("endpoint_ip_attribution_logged", "DNS query logs preserve original client IP/user (not hidden behind resolver NAT)", "bool"),
    ("doh_bypass_sinkhole_siem", "DoH bypass attempts and sinkhole hits trigger high-priority SIEM alerts", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DoH/DoT bypass & protective-DNS sinkhole findings", "text"),
]

_DEMO_DOH = [
    {
        "egress_zone": "corp-workstation-pdns-egress",
        "pdns_stack": "PAN-OS DNS Security + Infoblox PDNS + Sinkhole",
        "public_doh_dot_blocked": True,
        "direct_port53_egress_denied": True,
        "c2_malware_sinkhole_active": True,
        "endpoint_ip_attribution_logged": True,
        "doh_bypass_sinkhole_siem": True,
    },
    {
        "egress_zone": "open-egress-browser-doh-bypass",
        "pdns_stack": "Unrestricted Port 53 + Browser Default Public DoH Allowed",
        "public_doh_dot_blocked": False,
        "direct_port53_egress_denied": False,
        "c2_malware_sinkhole_active": False,
        "endpoint_ip_attribution_logged": False,
        "doh_bypass_sinkhole_siem": False,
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


def audit_doh_dot_bypass_sinkhole(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DOH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("public_doh_dot_blocked", False):
            risk += 30
            notes.append("Public DoH/DoT endpoints allowed (malware/browsers silently bypass Protective DNS)")
        if not item.get("direct_port53_egress_denied", False):
            risk += 25
            notes.append("Endpoints can query external port-53 resolvers directly (DNS tunneling blind spot)")
        if not item.get("c2_malware_sinkhole_active", False):
            risk += 20
            notes.append("No internal DNS sinkhole IP to identify infected hosts calling out to C2")
        if not item.get("endpoint_ip_attribution_logged", False):
            risk += 15
            notes.append("DNS logs lose true client IP behind recursive forwarder NAT")
        if not item.get("doh_bypass_sinkhole_siem", False):
            risk += 10
            notes.append("Sinkhole hits and DoH bypass attempts not alerting SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "egress_zone": str(item.get("egress_zone", "unknown")),
            "pdns_stack": str(item.get("pdns_stack", "unknown")),
            "public_doh_dot_blocked": bool(item.get("public_doh_dot_blocked", False)),
            "direct_port53_egress_denied": bool(item.get("direct_port53_egress_denied", False)),
            "c2_malware_sinkhole_active": bool(item.get("c2_malware_sinkhole_active", False)),
            "endpoint_ip_attribution_logged": bool(item.get("endpoint_ip_attribution_logged", False)),
            "doh_bypass_sinkhole_siem": bool(item.get("doh_bypass_sinkhole_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_zero_trust_dns_over_https_doh_bypass_sinkhole_auditor",
        "standards": ["NSA/CISA Protective DNS (PDNS)", "NIST SP 800-81-2"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DoH / DoT Bypass Prevention, Resolver Pinning & Sinkhole Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Egress Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Egress Zone | PDNS Stack | DoH/DoT Blk | No Dir 53 | Sinkhole | Client IP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['egress_zone']} | {r['pdns_stack']} | "
            f"{'Yes' if r['public_doh_dot_blocked'] else 'No'} | "
            f"{'Yes' if r['direct_port53_egress_denied'] else 'No'} | "
            f"{'Yes' if r['c2_malware_sinkhole_active'] else 'No'} | "
            f"{'Yes' if r['endpoint_ip_attribution_logged'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/doh-dot-bypass-resolver-sinkhole/audit")
async def api_audit_doh_bypass(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_doh_dot_bypass_sinkhole(body.get("items"))


@router.post("/network/doh-dot-bypass-resolver-sinkhole.md", response_class=PlainTextResponse)
async def md_audit_doh_bypass(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_doh_dot_bypass_sinkhole(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
