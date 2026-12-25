"""Enterprise Secure Web Gateway (SWG) TLS Decryption, DLP & Shadow-AI Egress Auditor.

Evaluates enterprise SWG platforms (Zscaler ZIA, Netskope SWG, Palo Alto Prisma
Access, Cisco Umbrella) for selective TLS 1.3 decryption, inline DLP blocking
PII/source-code exfiltration, unsanctioned generative-AI/file-share upload
blocks, newly-registered domain blocks, and SIEM SWG-DLP telemetry.
Aligned with NIST SP 800-53 SC-7 / AC-4 and CISA Zero Trust Maturity Model.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SWG_DLP = [
    ("swg_tenant", "Enterprise Secure Web Gateway tenant or egress proxy policy group", "text"),
    ("swg_vendor", "Vendor (Zscaler ZIA, Netskope SWG, Prisma Access, Cisco Umbrella)", "text"),
    ("tls13_inspect_with_privacy_bypass", "TLS 1.3 inspection active on risky/general web with HIPAA/banking bypasses", "bool"),
    ("inline_dlp_pii_code_blocked", "Inline SWG DLP blocks outbound PII, PCI, secrets and proprietary source uploads", "bool"),
    ("shadow_ai_fileshare_governed", "Unsanctioned GenAI chatbots and personal cloud file-shares blocked/read-only", "bool"),
    ("nrd_parked_domains_blocked", "Newly Registered Domains (<30d), parked and uncategorized domains blocked", "bool"),
    ("swg_dlp_blocks_streamed_siem", "SWG DLP blocks, TLS decrypt errors and malware downloads streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SWG TLS decryption, DLP & shadow-AI egress findings", "text"),
]

_DEMO_SWG = [
    {
        "swg_tenant": "corp-global-zia-swg-egress",
        "swg_vendor": "Zscaler ZIA + Inline Cloud DLP",
        "tls13_inspect_with_privacy_bypass": True,
        "inline_dlp_pii_code_blocked": True,
        "shadow_ai_fileshare_governed": True,
        "nrd_parked_domains_blocked": True,
        "swg_dlp_blocks_streamed_siem": True,
    },
    {
        "swg_tenant": "uninspected-direct-egress-proxy",
        "swg_vendor": "Basic URL Filter Only (No TLS Inspect / No DLP)",
        "tls13_inspect_with_privacy_bypass": False,
        "inline_dlp_pii_code_blocked": False,
        "shadow_ai_fileshare_governed": False,
        "nrd_parked_domains_blocked": False,
        "swg_dlp_blocks_streamed_siem": False,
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


def audit_swg_tls_dlp_shadow_ai(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SWG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tls13_inspect_with_privacy_bypass", False):
            risk += 25
            notes.append("SWG lacks TLS decryption (encrypted malware downloads and exfil pass blind)")
        if not item.get("inline_dlp_pii_code_blocked", False):
            risk += 25
            notes.append("No inline SWG DLP blocking outbound PII, secrets or source-code uploads")
        if not item.get("shadow_ai_fileshare_governed", False):
            risk += 20
            notes.append("Unsanctioned shadow-AI and personal file-share uploads remain unrestricted")
        if not item.get("nrd_parked_domains_blocked", False):
            risk += 15
            notes.append("Newly registered (<30d) and uncategorized phishing/C2 domains not blocked")
        if not item.get("swg_dlp_blocks_streamed_siem", False):
            risk += 15
            notes.append("SWG DLP block and malware telemetry not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "swg_tenant": str(item.get("swg_tenant", "unknown")),
            "swg_vendor": str(item.get("swg_vendor", "unknown")),
            "tls13_inspect_with_privacy_bypass": bool(item.get("tls13_inspect_with_privacy_bypass", False)),
            "inline_dlp_pii_code_blocked": bool(item.get("inline_dlp_pii_code_blocked", False)),
            "shadow_ai_fileshare_governed": bool(item.get("shadow_ai_fileshare_governed", False)),
            "nrd_parked_domains_blocked": bool(item.get("nrd_parked_domains_blocked", False)),
            "swg_dlp_blocks_streamed_siem": bool(item.get("swg_dlp_blocks_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_swg_tls_decrypt_dlp_shadow_ai_egress_auditor",
        "standards": ["NIST SP 800-53 SC-7/AC-4", "CISA ZTMM v2.0"],
        "total_tenants": len(results),
        "critical_tenants": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Secure Web Gateway (SWG) TLS Decryption, DLP & Shadow-AI Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SWG Tenants Audited:** {report['total_tenants']} ({report['critical_tenants']} critical)",
        "",
        "| Tenant | Vendor | TLS Inspect | Inline DLP | Shadow-AI | NRD Block | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['swg_tenant']} | {r['swg_vendor']} | "
            f"{'Yes' if r['tls13_inspect_with_privacy_bypass'] else 'No'} | "
            f"{'Yes' if r['inline_dlp_pii_code_blocked'] else 'No'} | "
            f"{'Yes' if r['shadow_ai_fileshare_governed'] else 'No'} | "
            f"{'Yes' if r['nrd_parked_domains_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/swg-tls-decrypt-dlp-shadow-ai/audit")
async def api_audit_swg_dlp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_swg_tls_dlp_shadow_ai(body.get("items"))


@router.post("/network/swg-tls-decrypt-dlp-shadow-ai.md", response_class=PlainTextResponse)
async def md_audit_swg_dlp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_swg_tls_dlp_shadow_ai(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
