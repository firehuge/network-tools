"""Enterprise GSLB / Multi-Region ADC Failover & TLS Cipher Parity Auditor.

Evaluates global load balancers (F5 BIG-IP DNS, Cloudflare LB, AWS Route 53,
NS1) for automated active-active health drain, primary/DR WAF & TLS 1.3 cipher
parity, DNSSEC-signed GSLB zones, origin-pool mTLS, and SIEM failover alerts.
Aligned with NIST SP 800-53 CP-10 / SC-8 and NIST SP 800-52 Rev 2.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_GSLB_ADC = [
    ("gslb_service", "Global load-balanced application or VIP pool", "text"),
    ("gslb_platform", "Platform (F5 BIG-IP DNS + LTM, Cloudflare LB, Route 53 + ALB)", "text"),
    ("health_drain_automated", "Automated multi-region health probes drain failing VIPs in <30s", "bool"),
    ("primary_dr_waf_tls_parity", "DR/standby ADC enforces identical WAF rules and TLS 1.3 ciphers as Primary", "bool"),
    ("gslb_dnssec_signed", "GSLB delegation zones are DNSSEC-signed with automated key rollover", "bool"),
    ("origin_pool_mtls_enforced", "ADC-to-origin backend pools enforce mTLS and verified server certs", "bool"),
    ("gslb_failover_alerts_siem", "VIP failover transitions, cert drift and WAF bypasses alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified GSLB / multi-region ADC failover & TLS parity findings", "text"),
]

_DEMO_GSLB = [
    {
        "gslb_service": "app.example.com-global-vip",
        "gslb_platform": "F5 BIG-IP DNS + Active-Active LTM + ASM",
        "health_drain_automated": True,
        "primary_dr_waf_tls_parity": True,
        "gslb_dnssec_signed": True,
        "origin_pool_mtls_enforced": True,
        "gslb_failover_alerts_siem": True,
    },
    {
        "gslb_service": "dr-portal.example.org-cold-vip",
        "gslb_platform": "Manual DNS Cutover + Unpatched DR ADC",
        "health_drain_automated": False,
        "primary_dr_waf_tls_parity": False,
        "gslb_dnssec_signed": False,
        "origin_pool_mtls_enforced": False,
        "gslb_failover_alerts_siem": False,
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


def audit_gslb_adc_tls_parity(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GSLB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("health_drain_automated", False):
            risk += 20
            notes.append("GSLB lacks automated health probes and sub-30s failover drain")
        if not item.get("primary_dr_waf_tls_parity", False):
            risk += 30
            notes.append("DR ADC lags Primary on WAF signatures or allows weaker TLS ciphers")
        if not item.get("gslb_dnssec_signed", False):
            risk += 15
            notes.append("GSLB delegation zone lacks DNSSEC signing")
        if not item.get("origin_pool_mtls_enforced", False):
            risk += 20
            notes.append("ADC-to-backend origin pool runs plaintext HTTP or skips cert validation")
        if not item.get("gslb_failover_alerts_siem", False):
            risk += 15
            notes.append("GSLB failover events and primary/DR config drift not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "gslb_service": str(item.get("gslb_service", "unknown")),
            "gslb_platform": str(item.get("gslb_platform", "unknown")),
            "health_drain_automated": bool(item.get("health_drain_automated", False)),
            "primary_dr_waf_tls_parity": bool(item.get("primary_dr_waf_tls_parity", False)),
            "gslb_dnssec_signed": bool(item.get("gslb_dnssec_signed", False)),
            "origin_pool_mtls_enforced": bool(item.get("origin_pool_mtls_enforced", False)),
            "gslb_failover_alerts_siem": bool(item.get("gslb_failover_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_load_balancer_gslb_anycast_failover_tls_auditor",
        "standards": ["NIST SP 800-53 CP-10 / SC-8", "NIST SP 800-52 Rev 2"],
        "total_services": len(results),
        "critical_services": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise GSLB / Multi-Region ADC Failover & TLS Cipher Parity Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **GSLB Services Audited:** {report['total_services']} ({report['critical_services']} critical)",
        "",
        "| Service | Platform | Auto Drain | WAF/TLS Parity | DNSSEC | Origin mTLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['gslb_service']} | {r['gslb_platform']} | "
            f"{'Yes' if r['health_drain_automated'] else 'No'} | "
            f"{'Yes' if r['primary_dr_waf_tls_parity'] else 'No'} | "
            f"{'Yes' if r['gslb_dnssec_signed'] else 'No'} | "
            f"{'Yes' if r['origin_pool_mtls_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/gslb-multi-region-adc-tls-parity/audit")
async def api_audit_gslb_adc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_gslb_adc_tls_parity(body.get("items"))


@router.post("/network/gslb-multi-region-adc-tls-parity.md", response_class=PlainTextResponse)
async def md_audit_gslb_adc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_gslb_adc_tls_parity(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
