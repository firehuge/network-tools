"""Enterprise SWG Forward Proxy, PAC Integrity & Remote Browser Isolation Auditor.

Evaluates SWG stacks (Zscaler ZIA, Netskope, Cisco Umbrella SIG, Prisma Access
SWG) for forced proxy egress (zero direct 80/443 firewall bypass), newly
registered domain (NRD <30d) & uncategorized URL block/RBI isolation, signed
PAC integrity, Shadow-SaaS/GenAI upload DLP, and SIEM blocked-C2 alerting.
Aligned with CISA TIC 3.0 Web Egress, NIST SP 800-53 SC-7 & Zero Trust SWG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SWG_PROXY = [
    ("swg_tenant_region", "Enterprise Secure Web Gateway tenant or egress region", "text"),
    ("swg_stack", "SWG Stack (Zscaler ZIA, Netskope SWG, Cisco Umbrella SIG, Prisma Access)", "text"),
    ("direct_80_443_egress_blocked", "Perimeter firewalls block direct TCP 80/443 egress forcing 100% web traffic via SWG", "bool"),
    ("nrd_uncategorized_rbi_blocked", "Newly Registered Domains (<30d) and uncategorized sites blocked or routed to RBI", "bool"),
    ("signed_pac_no_wpad_hijack", "PAC files hosted over HTTPS with integrity pinning and WPAD auto-discovery disabled", "bool"),
    ("shadow_saas_genai_dlp_enforced", "Inline SWG DLP blocks unsanctioned Shadow-SaaS and confidential GenAI file uploads", "bool"),
    ("swg_c2_nrd_blocks_siem", "SWG C2/phishing/NRD blocks and proxy-bypass attempts stream in real time to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SWG forward-proxy, PAC integrity & RBI security findings", "text"),
]

_DEMO_SWG = [
    {
        "swg_tenant_region": "prod-zscaler-zia-rbi-forced-egress",
        "swg_stack": "Zscaler ZIA + RBI (Zero Direct 80/443 + NRD<30d Blocked + Inline GenAI DLP)",
        "direct_80_443_egress_blocked": True,
        "nrd_uncategorized_rbi_blocked": True,
        "signed_pac_no_wpad_hijack": True,
        "shadow_saas_genai_dlp_enforced": True,
        "swg_c2_nrd_blocks_siem": True,
    },
    {
        "swg_tenant_region": "legacy-optional-proxy-open-443",
        "swg_stack": "Optional Proxy (Direct 443 Allowed / Open NRD Sites / HTTP WPAD / No SaaS DLP)",
        "direct_80_443_egress_blocked": False,
        "nrd_uncategorized_rbi_blocked": False,
        "signed_pac_no_wpad_hijack": False,
        "shadow_saas_genai_dlp_enforced": False,
        "swg_c2_nrd_blocks_siem": False,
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


def audit_swg_forward_proxy_rbi(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SWG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("direct_80_443_egress_blocked", False):
            risk += 30
            notes.append("Open direct TCP 80/443 egress lets malware and users trivially bypass SWG inspection")
        if not item.get("nrd_uncategorized_rbi_blocked", False):
            risk += 25
            notes.append("Allowing Newly Registered Domains (<30d) & uncategorized URLs exposes users to fresh phishing/C2")
        if not item.get("shadow_saas_genai_dlp_enforced", False):
            risk += 20
            notes.append("Missing inline Shadow-SaaS/GenAI DLP permits silent corporate IP exfiltration")
        if not item.get("signed_pac_no_wpad_hijack", False):
            risk += 15
            notes.append("Unsecured HTTP PAC/WPAD allows LAN attackers to hijack browser proxy routing")
        if not item.get("swg_c2_nrd_blocks_siem", False):
            risk += 10
            notes.append("SWG C2/NRD blocks and direct-egress denies not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "swg_tenant_region": str(item.get("swg_tenant_region", "unknown")),
            "swg_stack": str(item.get("swg_stack", "unknown")),
            "direct_80_443_egress_blocked": bool(item.get("direct_80_443_egress_blocked", False)),
            "nrd_uncategorized_rbi_blocked": bool(item.get("nrd_uncategorized_rbi_blocked", False)),
            "signed_pac_no_wpad_hijack": bool(item.get("signed_pac_no_wpad_hijack", False)),
            "shadow_saas_genai_dlp_enforced": bool(item.get("shadow_saas_genai_dlp_enforced", False)),
            "swg_c2_nrd_blocks_siem": bool(item.get("swg_c2_nrd_blocks_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_swg_forward_proxy_pac_url_cat_browser_isolation_auditor",
        "standards": ["CISA TIC 3.0 Web Egress", "NIST SP 800-53 SC-7", "Zero Trust SWG"],
        "total_tenants": len(results),
        "critical_tenants": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SWG Forward Proxy, PAC Integrity & Remote Browser Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SWG Tenants Audited:** {report['total_tenants']} ({report['critical_tenants']} critical)",
        "",
        "| SWG Tenant | Stack | No Direct 443 | NRD/RBI | Signed PAC | SaaS DLP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['swg_tenant_region']} | {r['swg_stack']} | "
            f"{'Yes' if r['direct_80_443_egress_blocked'] else 'No'} | "
            f"{'Yes' if r['nrd_uncategorized_rbi_blocked'] else 'No'} | "
            f"{'Yes' if r['signed_pac_no_wpad_hijack'] else 'No'} | "
            f"{'Yes' if r['shadow_saas_genai_dlp_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/swg-forward-proxy-rbi-url-cat/audit")
async def api_audit_swg_proxy(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_swg_forward_proxy_rbi(body.get("items"))


@router.post("/network/swg-forward-proxy-rbi-url-cat.md", response_class=PlainTextResponse)
async def md_audit_swg_proxy(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_swg_forward_proxy_rbi(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
