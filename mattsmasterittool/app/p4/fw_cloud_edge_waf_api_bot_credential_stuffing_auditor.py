"""Edge WAF Credential-Stuffing, Account-Takeover & Origin Cloaking Auditor.

Evaluates public web/API edge WAFs for login/MFA rate-limiting and bot-score
challenges, leaked-credential header blocking, geo/ASN velocity rules,
strict origin-IP cloaking (zero WAF bypass), and SIEM ATO alerting.
Aligned with OWASP Automated Threats, NIST SP 800-63B, and PCI-DSS v4.0.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EDGE_ATO = [
    ("edge_property", "Public web app or API edge WAF property name", "text"),
    ("waf_provider", "Provider (Cloudflare WAF, AWS WAF, Akamai App & API, F5 XC)", "text"),
    ("auth_rate_limit_bot_score", "Login, MFA and reset endpoints enforce rate limits + bot scoring", "bool"),
    ("leaked_cred_check_active", "WAF blocks or challenges known breached credential pairs", "bool"),
    ("geo_asn_velocity_rules", "Anomalous ASN, datacenter-IP and impossible-travel velocity blocked", "bool"),
    ("origin_ip_cloaked_mtls", "Origin firewall drops all non-WAF IPs and enforces origin mTLS", "bool"),
    ("ato_telemetry_to_siem", "Credential-stuffing spikes and WAF blocks streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Edge WAF ATO & origin-cloaking findings", "text"),
]

_DEMO_EDGE_ATO = [
    {
        "edge_property": "portal-prod-cloudflare-ato-shield",
        "waf_provider": "Cloudflare Enterprise WAF + Bot Mgmt",
        "auth_rate_limit_bot_score": True,
        "leaked_cred_check_active": True,
        "geo_asn_velocity_rules": True,
        "origin_ip_cloaked_mtls": True,
        "ato_telemetry_to_siem": True,
    },
    {
        "edge_property": "legacy-customer-login-direct-origin",
        "waf_provider": "Exposed Origin / Basic WAF",
        "auth_rate_limit_bot_score": False,
        "leaked_cred_check_active": False,
        "geo_asn_velocity_rules": False,
        "origin_ip_cloaked_mtls": False,
        "ato_telemetry_to_siem": False,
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


def audit_edge_waf_ato(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_EDGE_ATO
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("auth_rate_limit_bot_score", False):
            risk += 25
            notes.append("Auth/login endpoints lack WAF rate-limiting and bot-score enforcement")
        if not item.get("leaked_cred_check_active", False):
            risk += 20
            notes.append("Breached-credential stuffing protection is disabled on login routes")
        if not item.get("geo_asn_velocity_rules", False):
            risk += 15
            notes.append("No datacenter-ASN or credential-spray velocity blocking")
        if not item.get("origin_ip_cloaked_mtls", False):
            risk += 25
            notes.append("Origin server reachable directly on public IP bypassing edge WAF")
        if not item.get("ato_telemetry_to_siem", False):
            risk += 15
            notes.append("WAF credential-stuffing telemetry not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_property": str(item.get("edge_property", "unknown")),
            "waf_provider": str(item.get("waf_provider", "unknown")),
            "auth_rate_limit_bot_score": bool(item.get("auth_rate_limit_bot_score", False)),
            "leaked_cred_check_active": bool(item.get("leaked_cred_check_active", False)),
            "geo_asn_velocity_rules": bool(item.get("geo_asn_velocity_rules", False)),
            "origin_ip_cloaked_mtls": bool(item.get("origin_ip_cloaked_mtls", False)),
            "ato_telemetry_to_siem": bool(item.get("ato_telemetry_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_edge_waf_api_bot_credential_stuffing_auditor",
        "standards": ["OWASP Automated Threats", "NIST SP 800-63B", "PCI-DSS v4.0.1"],
        "total_properties": len(results),
        "critical_properties": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Edge WAF Credential-Stuffing, ATO & Origin Cloaking Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Properties Audited:** {report['total_properties']} ({report['critical_properties']} critical)",
        "",
        "| Property | WAF | Auth Rate/Bot | Leaked Creds | ASN Velocity | Origin Cloak | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_property']} | {r['waf_provider']} | "
            f"{'Yes' if r['auth_rate_limit_bot_score'] else 'No'} | "
            f"{'Yes' if r['leaked_cred_check_active'] else 'No'} | "
            f"{'Yes' if r['geo_asn_velocity_rules'] else 'No'} | "
            f"{'Yes' if r['origin_ip_cloaked_mtls'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/edge-waf-ato-credential-stuffing/audit")
async def api_audit_edge_ato(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_edge_waf_ato(body.get("items"))


@router.post("/network/edge-waf-ato-credential-stuffing.md", response_class=PlainTextResponse)
async def md_audit_edge_ato(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_edge_waf_ato(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
