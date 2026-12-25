"""Enterprise Edge WAF Bot Management, Credential-Stuffing & Scraper Defense Auditor.

Evaluates internet-facing login, checkout & API edges (Cloudflare Bot
Management, Akamai Bot Manager, F5 Distributed Cloud, AWS WAF Bot Control)
for credential-stuffing velocity throttling, behavioral/JA4+ headless-bot
scoring, verified good-bot cryptographic allowlisting (no spoofed Googlebot
UA bypass), leaked-credential check integration, and SIEM ATO-surge alerting.
Aligned with OWASP Automated Threats to Web Apps & NIST SP 800-63B.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WAF_BOT = [
    ("waf_bot_edge_app", "Enterprise internet-facing login, checkout or public API edge property", "text"),
    ("bot_defense_stack", "Bot Defense Stack (Cloudflare Bot Mgmt, Akamai Bot Manager, F5 XC, AWS WAF Bot)", "text"),
    ("cred_stuffing_velocity_blocked", "Auth endpoints enforce per-IP/ASN/JA4 credential-stuffing velocity caps & challenge gates", "bool"),
    ("behavioral_ja4_headless_scoring", "Behavioral telemetry & JA4+ fingerprinting block headless Puppeteer/Playwright ATO bots", "bool"),
    ("verified_goodbot_no_ua_spoof", "Search-engine allowlists verify reverse-DNS/ASN crypto (blocking spoofed User-Agent bypass)", "bool"),
    ("leaked_cred_check_integrated", "Edge WAF flags or blocks logins matching known breached credential-stuffing corpuses", "bool"),
    ("ato_surge_bot_telemetry_siem", "Credential-stuffing waves, carding spikes and bot-challenge surges alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Edge WAF bot management & credential-stuffing defense findings", "text"),
]

_DEMO_BOT = [
    {
        "waf_bot_edge_app": "prod-portal-cloudflare-botmgmt-ja4",
        "bot_defense_stack": "Cloudflare Enterprise Bot Mgmt (JA4+ Scoring + Cred-Stuffing Lock + Leaked-Cred Check)",
        "cred_stuffing_velocity_blocked": True,
        "behavioral_ja4_headless_scoring": True,
        "verified_goodbot_no_ua_spoof": True,
        "leaked_cred_check_integrated": True,
        "ato_surge_bot_telemetry_siem": True,
    },
    {
        "waf_bot_edge_app": "legacy-login-basic-ip-ratelimit-only",
        "bot_defense_stack": "Basic WAF Only (No Bot Scoring / Spoofable Googlebot UA Allowlist / No ATO Guard)",
        "cred_stuffing_velocity_blocked": False,
        "behavioral_ja4_headless_scoring": False,
        "verified_goodbot_no_ua_spoof": False,
        "leaked_cred_check_integrated": False,
        "ato_surge_bot_telemetry_siem": False,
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


def audit_waf_bot_mgmt_cred_stuffing(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BOT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("cred_stuffing_velocity_blocked", False):
            risk += 30
            notes.append("Unthrottled login endpoints enable high-speed distributed credential-stuffing account takeovers")
        if not item.get("behavioral_ja4_headless_scoring", False):
            risk += 25
            notes.append("Missing behavioral/JA4+ bot scoring lets residential-proxy headless bots bypass IP rate limits")
        if not item.get("verified_goodbot_no_ua_spoof", False):
            risk += 20
            notes.append("String-only User-Agent allowlists let attackers bypass WAF by sending User-Agent: Googlebot")
        if not item.get("leaked_cred_check_integrated", False):
            risk += 15
            notes.append("No edge leaked-credential check allows known breached password pairs to hit identity backend")
        if not item.get("ato_surge_bot_telemetry_siem", False):
            risk += 10
            notes.append("Automated ATO and carding bot waves not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "waf_bot_edge_app": str(item.get("waf_bot_edge_app", "unknown")),
            "bot_defense_stack": str(item.get("bot_defense_stack", "unknown")),
            "cred_stuffing_velocity_blocked": bool(item.get("cred_stuffing_velocity_blocked", False)),
            "behavioral_ja4_headless_scoring": bool(item.get("behavioral_ja4_headless_scoring", False)),
            "verified_goodbot_no_ua_spoof": bool(item.get("verified_goodbot_no_ua_spoof", False)),
            "leaked_cred_check_integrated": bool(item.get("leaked_cred_check_integrated", False)),
            "ato_surge_bot_telemetry_siem": bool(item.get("ato_surge_bot_telemetry_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bot_management_credential_stuffing_ja4_waf_edge_auditor",
        "standards": ["OWASP Automated Threats to Web Apps", "NIST SP 800-63B"],
        "total_properties": len(results),
        "critical_properties": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Edge WAF Bot Management, Credential-Stuffing & Scraper Defense Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Edge Properties Audited:** {report['total_properties']} ({report['critical_properties']} critical)",
        "",
        "| Edge Property | Stack | Cred-Stuff | JA4+ Bot | No UA Spoof | Leaked Cred | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['waf_bot_edge_app']} | {r['bot_defense_stack']} | "
            f"{'Yes' if r['cred_stuffing_velocity_blocked'] else 'No'} | "
            f"{'Yes' if r['behavioral_ja4_headless_scoring'] else 'No'} | "
            f"{'Yes' if r['verified_goodbot_no_ua_spoof'] else 'No'} | "
            f"{'Yes' if r['leaked_cred_check_integrated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/waf-bot-mgmt-cred-stuffing-sec/audit")
async def api_audit_waf_bot(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_waf_bot_mgmt_cred_stuffing(body.get("items"))


@router.post("/network/waf-bot-mgmt-cred-stuffing-sec.md", response_class=PlainTextResponse)
async def md_audit_waf_bot(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_waf_bot_mgmt_cred_stuffing(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
