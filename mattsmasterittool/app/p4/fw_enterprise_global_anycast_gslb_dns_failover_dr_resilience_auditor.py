"""Enterprise Global Anycast / GSLB DNS Active-Active Failover & DR Auditor.

Evaluates global application-delivery perimeters (F5 BIG-IP DNS/GTM, AWS
Route 53 ARC, Cloudflare Load Balancing, NS1) for multi-region health-checked
active-active GSLB with sub-60s automated failover, DNSSEC-signed delegated
zones & authenticated probes, verified low-TTL (<=60s) DR cutover tests,
split-horizon DNS hygiene, and SIEM GSLB-failover alerting.
Aligned with NIST SP 800-53 CP-10 / SC-20 & Enterprise Global DR Standards.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_GSLB_DR = [
    ("gslb_service_domain", "Enterprise global Anycast / GSLB application-delivery domain", "text"),
    ("gslb_platform_stack", "GSLB Stack (F5 BIG-IP DNS/GTM, AWS Route 53 ARC, Cloudflare LB, NS1)", "text"),
    ("multi_region_sub60s_failover", "Multi-region health-checked GSLB/Anycast automatically fails over in <60 seconds", "bool"),
    ("dnssec_signed_auth_probes", "GSLB delegated zones are DNSSEC-signed and health probes use isolated authenticated paths", "bool"),
    ("low_ttl_live_dr_drills_passed", "DR cutover records enforce TTL <=60s and passed semi-annual live regional failover drills", "bool"),
    ("split_horizon_internal_no_leak", "Split-horizon DNS cleanly separates internal RFC1918 records from public GSLB zones", "bool"),
    ("gslb_pool_failover_siem", "GSLB pool-down events, Anycast BGP withdrawals and DR failovers alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Global Anycast / GSLB DNS failover & DR resilience findings", "text"),
]

_DEMO_GSLB = [
    {
        "gslb_service_domain": "prod-global-f5-gtm-route53-arc-aa",
        "gslb_platform_stack": "F5 BIG-IP DNS + Route 53 ARC (Sub-60s Active-Active + DNSSEC + Semi-Annual Drills)",
        "multi_region_sub60s_failover": True,
        "dnssec_signed_auth_probes": True,
        "low_ttl_live_dr_drills_passed": True,
        "split_horizon_internal_no_leak": True,
        "gslb_pool_failover_siem": True,
    },
    {
        "gslb_service_domain": "legacy-single-region-3600s-ttl-dns",
        "gslb_platform_stack": "Single-Region Static DNS (3600s TTL / Manual DR Cutover / Internal IP Leak)",
        "multi_region_sub60s_failover": False,
        "dnssec_signed_auth_probes": False,
        "low_ttl_live_dr_drills_passed": False,
        "split_horizon_internal_no_leak": False,
        "gslb_pool_failover_siem": False,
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


def audit_gslb_anycast_dns_dr_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GSLB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("multi_region_sub60s_failover", False):
            risk += 30
            notes.append("Single-region or manual-only DNS failover guarantees extended outages during regional incidents")
        if not item.get("low_ttl_live_dr_drills_passed", False):
            risk += 25
            notes.append("High DNS TTLs (>60s) or untested DR cutover runbooks stall client failover for hours")
        if not item.get("dnssec_signed_auth_probes", False):
            risk += 20
            notes.append("Unsigned GSLB zones or unauthenticated health-probes risk DNS cache poisoning & false failovers")
        if not item.get("split_horizon_internal_no_leak", False):
            risk += 15
            notes.append("Missing split-horizon hygiene leaks internal hostnames and private IP topology publicly")
        if not item.get("gslb_pool_failover_siem", False):
            risk += 10
            notes.append("GSLB pool-down and regional failover events not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "gslb_service_domain": str(item.get("gslb_service_domain", "unknown")),
            "gslb_platform_stack": str(item.get("gslb_platform_stack", "unknown")),
            "multi_region_sub60s_failover": bool(item.get("multi_region_sub60s_failover", False)),
            "dnssec_signed_auth_probes": bool(item.get("dnssec_signed_auth_probes", False)),
            "low_ttl_live_dr_drills_passed": bool(item.get("low_ttl_live_dr_drills_passed", False)),
            "split_horizon_internal_no_leak": bool(item.get("split_horizon_internal_no_leak", False)),
            "gslb_pool_failover_siem": bool(item.get("gslb_pool_failover_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_global_anycast_gslb_dns_failover_dr_resilience_auditor",
        "standards": ["NIST SP 800-53 CP-10/SC-20", "Enterprise Global GSLB DR Standard"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Global Anycast / GSLB DNS Active-Active Failover & DR Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **GSLB Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| GSLB Domain | Stack | <60s Failover | DNSSEC/Probes | DR Drills | Split-Horizon | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['gslb_service_domain']} | {r['gslb_platform_stack']} | "
            f"{'Yes' if r['multi_region_sub60s_failover'] else 'No'} | "
            f"{'Yes' if r['dnssec_signed_auth_probes'] else 'No'} | "
            f"{'Yes' if r['low_ttl_live_dr_drills_passed'] else 'No'} | "
            f"{'Yes' if r['split_horizon_internal_no_leak'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/gslb-anycast-dns-dr-failover-sec/audit")
async def api_audit_gslb_dr(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_gslb_anycast_dns_dr_failover(body.get("items"))


@router.post("/network/gslb-anycast-dns-dr-failover-sec.md", response_class=PlainTextResponse)
async def md_audit_gslb_dr(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_gslb_anycast_dns_dr_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
