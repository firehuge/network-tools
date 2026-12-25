"""Enterprise WAF OWASP CRS Blocking-Mode, Virtual-Patching & Zero-Day SLA Auditor.

Evaluates enterprise WAF fleets (Cloudflare WAF, AWS WAF, F5 AWAF, Imperva,
Akamai Kona) for active blocking mode on OWASP CRS SQLi/XSS/RCE/SSRF rules,
<24h emergency virtual-patching SLA for CISA KEV web CVEs, JSON/XML body
inspection, zero stale allowlist bypasses, and SIEM WAF-block telemetry.
Aligned with PCI-DSS v4.0.1 Req 6.4.2, OWASP CRS v4, and CISA BOD 22-01.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WAF_CRS = [
    ("waf_policy", "Enterprise WAF policy or protected public application group", "text"),
    ("waf_vendor", "WAF Vendor (Cloudflare WAF, AWS WAF v2, F5 AWAF, Imperva, Akamai)", "text"),
    ("owasp_crs_blocking_mode", "OWASP CRS SQLi/XSS/RCE/SSRF rules enforced in Blocking mode (not Detect-only)", "bool"),
    ("kev_virtual_patch_24h_sla", "Emergency virtual-patching rules deployed within 24h for CISA KEV web CVEs", "bool"),
    ("json_xml_body_inspection_on", "Full JSON/XML/multipart body parsing enabled with strict payload-size caps", "bool"),
    ("no_stale_bypass_exclusions", "Temporary WAF exclusions carry expiration dates; zero stale global bypasses", "bool"),
    ("waf_block_events_siem", "WAF block/challenge events and rule-change audits streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified WAF OWASP CRS & virtual-patching findings", "text"),
]

_DEMO_WAF = [
    {
        "waf_policy": "prod-checkout-f5-awaf-crs4",
        "waf_vendor": "F5 BIG-IP AWAF + Cloudflare Managed Ruleset",
        "owasp_crs_blocking_mode": True,
        "kev_virtual_patch_24h_sla": True,
        "json_xml_body_inspection_on": True,
        "no_stale_bypass_exclusions": True,
        "waf_block_events_siem": True,
    },
    {
        "waf_policy": "legacy-portal-waf-count-only",
        "waf_vendor": "WAF Left in Count/Monitor Mode with Global Bypass",
        "owasp_crs_blocking_mode": False,
        "kev_virtual_patch_24h_sla": False,
        "json_xml_body_inspection_on": False,
        "no_stale_bypass_exclusions": False,
        "waf_block_events_siem": False,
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


def audit_waf_owasp_crs_virtual_patching(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WAF
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("owasp_crs_blocking_mode", False):
            risk += 30
            notes.append("WAF OWASP CRS rules left in Detect/Count mode instead of Blocking (fails PCI 6.4.2)")
        if not item.get("kev_virtual_patch_24h_sla", False):
            risk += 20
            notes.append("No <24h emergency virtual-patching workflow for exploited CISA KEV web CVEs")
        if not item.get("json_xml_body_inspection_on", False):
            risk += 20
            notes.append("JSON/XML body parsing disabled or oversized payloads bypass WAF inspection")
        if not item.get("no_stale_bypass_exclusions", False):
            risk += 15
            notes.append("Unexpired legacy WAF allowlist exclusions expose protected routes")
        if not item.get("waf_block_events_siem", False):
            risk += 15
            notes.append("WAF block telemetry and policy changes not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "waf_policy": str(item.get("waf_policy", "unknown")),
            "waf_vendor": str(item.get("waf_vendor", "unknown")),
            "owasp_crs_blocking_mode": bool(item.get("owasp_crs_blocking_mode", False)),
            "kev_virtual_patch_24h_sla": bool(item.get("kev_virtual_patch_24h_sla", False)),
            "json_xml_body_inspection_on": bool(item.get("json_xml_body_inspection_on", False)),
            "no_stale_bypass_exclusions": bool(item.get("no_stale_bypass_exclusions", False)),
            "waf_block_events_siem": bool(item.get("waf_block_events_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_waf_owasp_crs_virtual_patching_zero_day_auditor",
        "standards": ["PCI-DSS v4.0.1 Req 6.4.2", "OWASP CRS v4", "CISA BOD 22-01"],
        "total_policies": len(results),
        "critical_policies": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise WAF OWASP CRS Blocking-Mode, Virtual-Patching & Zero-Day SLA Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **WAF Policies Audited:** {report['total_policies']} ({report['critical_policies']} critical)",
        "",
        "| Policy | Vendor | Blocking | KEV 24h | Body Parse | Clean Excl | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['waf_policy']} | {r['waf_vendor']} | "
            f"{'Yes' if r['owasp_crs_blocking_mode'] else 'No'} | "
            f"{'Yes' if r['kev_virtual_patch_24h_sla'] else 'No'} | "
            f"{'Yes' if r['json_xml_body_inspection_on'] else 'No'} | "
            f"{'Yes' if r['no_stale_bypass_exclusions'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/waf-owasp-crs-virtual-patching-sla/audit")
async def api_audit_waf_crs(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_waf_owasp_crs_virtual_patching(body.get("items"))


@router.post("/network/waf-owasp-crs-virtual-patching-sla.md", response_class=PlainTextResponse)
async def md_audit_waf_crs(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_waf_owasp_crs_virtual_patching(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
