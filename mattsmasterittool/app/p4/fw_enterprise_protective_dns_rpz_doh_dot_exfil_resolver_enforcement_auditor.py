"""Enterprise Protective DNS (PDNS / RPZ / DoH-DoT Bypass Guard) Auditor.

Evaluates enterprise recursive DNS resolvers (Infoblox BloxOne, Cisco Umbrella,
CISA PDNS, Bind RPZ) for RPZ blocking of newly-registered domains (<30d), DGA &
C2, perimeter blocking of rogue external DoH (443) & DoT (853) bypass resolvers,
DNS-tunneling entropy/TXT-rate blocking, DNSSEC validation + RFC 9156 QNAME
minimization, and SIEM PDNS-RPZ/DoH-bypass alerting.
Aligned with NSA/CISA Selecting a Protective DNS Service & RFC 9156.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PDNS_RPZ = [
    ("pdns_resolver_tier", "Enterprise Protective DNS (PDNS) recursive resolver & RPZ enforcement tier", "text"),
    ("pdns_platform_stack", "PDNS Stack (Infoblox BloxOne, Cisco Umbrella, CISA PDNS, Unbound/BIND RPZ)", "text"),
    ("rpz_nrd_dga_c2_blocking", "RPZ feeds actively sinkhole/block C2, DGA, phishing & newly registered domains (<30d)", "bool"),
    ("rogue_doh_dot_bypass_blocked", "Perimeter FWs block direct UDP/TCP 53, DoT (853) & third-party DoH resolvers", "bool"),
    ("dns_tunnel_entropy_blocked", "High-entropy FQDN & abnormal TXT/NULL DNS-tunneling exfiltration blocked inline", "bool"),
    ("dnssec_val_qname_minimization", "Recursive resolvers enforce DNSSEC validation (AD flag) & RFC 9156 QNAME minimization", "bool"),
    ("pdns_rpz_doh_bypass_siem", "RPZ sinkhole hits, DNS-tunnel blocks & DoH-bypass attempts stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Protective DNS (PDNS), RPZ & DoH/DoT bypass findings", "text"),
]

_DEMO_PDNS = [
    {
        "pdns_resolver_tier": "prod-infoblox-pdns-rpz-doh-blocked",
        "pdns_platform_stack": "Infoblox BloxOne PDNS + FW Policy (RPZ NRD/DGA + Block Ext DoH/DoT + DNSSEC Val)",
        "rpz_nrd_dga_c2_blocking": True,
        "rogue_doh_dot_bypass_blocked": True,
        "dns_tunnel_entropy_blocked": True,
        "dnssec_val_qname_minimization": True,
        "pdns_rpz_doh_bypass_siem": True,
    },
    {
        "pdns_resolver_tier": "legacy-open-egress-53-unfiltered-doh",
        "pdns_platform_stack": "Unfiltered Forwarder (Open Outbound 53/853 / Browser DoH Allowed / No RPZ)",
        "rpz_nrd_dga_c2_blocking": False,
        "rogue_doh_dot_bypass_blocked": False,
        "dns_tunnel_entropy_blocked": False,
        "dnssec_val_qname_minimization": False,
        "pdns_rpz_doh_bypass_siem": False,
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


def audit_pdns_rpz_doh_dot_exfil_guard(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PDNS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rpz_nrd_dga_c2_blocking", False):
            risk += 30
            notes.append("Missing RPZ C2/DGA/NRD blocking forfeits the fastest layer-3 kill-switch against malware staging")
        if not item.get("rogue_doh_dot_bypass_blocked", False):
            risk += 25
            notes.append("Unblocked external DoH/DoT/53 lets browsers and malware bypass corporate PDNS logging and blocking")
        if not item.get("dns_tunnel_entropy_blocked", False):
            risk += 20
            notes.append("Uninspected high-entropy TXT/subdomain queries enable covert DNS-tunneling data exfiltration")
        if not item.get("dnssec_val_qname_minimization", False):
            risk += 15
            notes.append("Missing DNSSEC validation leaves resolvers vulnerable to cache-poisoning redirects")
        if not item.get("pdns_rpz_doh_bypass_siem", False):
            risk += 10
            notes.append("PDNS sinkhole hits and DoH-bypass attempts not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "pdns_resolver_tier": str(item.get("pdns_resolver_tier", "unknown")),
            "pdns_platform_stack": str(item.get("pdns_platform_stack", "unknown")),
            "rpz_nrd_dga_c2_blocking": bool(item.get("rpz_nrd_dga_c2_blocking", False)),
            "rogue_doh_dot_bypass_blocked": bool(item.get("rogue_doh_dot_bypass_blocked", False)),
            "dns_tunnel_entropy_blocked": bool(item.get("dns_tunnel_entropy_blocked", False)),
            "dnssec_val_qname_minimization": bool(item.get("dnssec_val_qname_minimization", False)),
            "pdns_rpz_doh_bypass_siem": bool(item.get("pdns_rpz_doh_bypass_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_protective_dns_rpz_doh_dot_exfil_resolver_enforcement_auditor",
        "standards": ["NSA/CISA Protective DNS Guide", "RFC 9156 QNAME Minimization"],
        "total_tiers": len(results),
        "critical_tiers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Protective DNS (PDNS / RPZ / DoH-DoT Bypass Guard) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **PDNS Tiers Audited:** {report['total_tiers']} ({report['critical_tiers']} critical)",
        "",
        "| PDNS Tier | Stack | RPZ NRD/C2 | Block DoH/DoT | Tunnel Guard | DNSSEC Val | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['pdns_resolver_tier']} | {r['pdns_platform_stack']} | "
            f"{'Yes' if r['rpz_nrd_dga_c2_blocking'] else 'No'} | "
            f"{'Yes' if r['rogue_doh_dot_bypass_blocked'] else 'No'} | "
            f"{'Yes' if r['dns_tunnel_entropy_blocked'] else 'No'} | "
            f"{'Yes' if r['dnssec_val_qname_minimization'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pdns-rpz-doh-dot-exfil-guard/audit")
async def api_audit_pdns_rpz(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pdns_rpz_doh_dot_exfil_guard(body.get("items"))


@router.post("/network/pdns-rpz-doh-dot-exfil-guard.md", response_class=PlainTextResponse)
async def md_audit_pdns_rpz(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pdns_rpz_doh_dot_exfil_guard(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
