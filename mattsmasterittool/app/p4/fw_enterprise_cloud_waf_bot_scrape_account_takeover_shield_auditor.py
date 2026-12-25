"""Enterprise Edge Bot Management, Credential-Stuffing & AI-Scraper Shield Auditor.

Evaluates CDN/edge WAF bot defenses (Cloudflare Bot Mgmt, Akamai Bot Manager,
F5 Distributed Cloud, AWS WAF Bot Control) for active challenge/block on login
and checkout endpoints, leaked-credential check headers, JA4T/headless-browser
fingerprinting, AI-scraper rate governance, and SIEM bot telemetry.
Aligned with OWASP Automated Threats (OAT) and NIST SP 800-63B.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BOT_SHIELD = [
    ("edge_app", "Protected public web application or login edge domain", "text"),
    ("bot_platform", "Platform (Cloudflare Bot Mgmt, Akamai Bot Manager, F5 XC, AWS WAF Bot)", "text"),
    ("login_checkout_bot_mitigated", "Active JS/Turnstile challenge or block enforced on login, reset and checkout", "bool"),
    ("leaked_cred_check_active", "Edge WAF checks login attempts against compromised-credential feeds", "bool"),
    ("ja4_headless_fingerprinting", "JA4/TLS + behavioral fingerprinting flags residential-proxy headless bots", "bool"),
    ("ai_scraper_rate_governed", "Unauthorized AI crawler/scraper user-agents and ASNs rate-capped or blocked", "bool"),
    ("bot_mitigation_logs_siem", "Bot score spikes, ATO waves and scraper blocks streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified edge bot management & AI-scraper shield findings", "text"),
]

_DEMO_BOT = [
    {
        "edge_app": "portal.example.com-login-edge",
        "bot_platform": "Cloudflare Enterprise Bot Mgmt + Leaked Cred Check",
        "login_checkout_bot_mitigated": True,
        "leaked_cred_check_active": True,
        "ja4_headless_fingerprinting": True,
        "ai_scraper_rate_governed": True,
        "bot_mitigation_logs_siem": True,
    },
    {
        "edge_app": "shop.example.org-unprotected-auth",
        "bot_platform": "Basic IP Rate-Limit Only (No Bot Defense)",
        "login_checkout_bot_mitigated": False,
        "leaked_cred_check_active": False,
        "ja4_headless_fingerprinting": False,
        "ai_scraper_rate_governed": False,
        "bot_mitigation_logs_siem": False,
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


def audit_edge_bot_ai_scraper_shield(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BOT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("login_checkout_bot_mitigated", False):
            risk += 30
            notes.append("Login/checkout endpoints lack active bot challenge or block enforcement")
        if not item.get("leaked_cred_check_active", False):
            risk += 20
            notes.append("No edge leaked-credential check to flag credential-stuffing attacks")
        if not item.get("ja4_headless_fingerprinting", False):
            risk += 20
            notes.append("Missing JA4/TLS & behavioral fingerprinting against residential-proxy bots")
        if not item.get("ai_scraper_rate_governed", False):
            risk += 15
            notes.append("Unchecked AI/content scrapers can harvest pricing/PII or exhaust origin CPU")
        if not item.get("bot_mitigation_logs_siem", False):
            risk += 15
            notes.append("Bot-defense and ATO surge logs not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "edge_app": str(item.get("edge_app", "unknown")),
            "bot_platform": str(item.get("bot_platform", "unknown")),
            "login_checkout_bot_mitigated": bool(item.get("login_checkout_bot_mitigated", False)),
            "leaked_cred_check_active": bool(item.get("leaked_cred_check_active", False)),
            "ja4_headless_fingerprinting": bool(item.get("ja4_headless_fingerprinting", False)),
            "ai_scraper_rate_governed": bool(item.get("ai_scraper_rate_governed", False)),
            "bot_mitigation_logs_siem": bool(item.get("bot_mitigation_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cloud_waf_bot_scrape_account_takeover_shield_auditor",
        "standards": ["OWASP Automated Threats (OAT)", "NIST SP 800-63B"],
        "total_apps": len(results),
        "critical_apps": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Edge Bot Management, Credential-Stuffing & AI-Scraper Shield Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Edge Apps Audited:** {report['total_apps']} ({report['critical_apps']} critical)",
        "",
        "| App | Platform | Auth Shield | Leaked Cred | JA4 Bot | AI Scraper | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['edge_app']} | {r['bot_platform']} | "
            f"{'Yes' if r['login_checkout_bot_mitigated'] else 'No'} | "
            f"{'Yes' if r['leaked_cred_check_active'] else 'No'} | "
            f"{'Yes' if r['ja4_headless_fingerprinting'] else 'No'} | "
            f"{'Yes' if r['ai_scraper_rate_governed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/edge-bot-mgmt-ai-scraper-shield/audit")
async def api_audit_bot_shield(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_edge_bot_ai_scraper_shield(body.get("items"))


@router.post("/network/edge-bot-mgmt-ai-scraper-shield.md", response_class=PlainTextResponse)
async def md_audit_bot_shield(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_edge_bot_ai_scraper_shield(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
