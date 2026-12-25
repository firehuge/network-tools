"""Enterprise SaaS CASB & HTTP Tenant-Restriction Header Enforcement Auditor.

Evaluates SWG/NGFW egress proxies for corporate SaaS tenant-restriction HTTP
header injection (M365, Google Workspace, Slack, GitHub), TLS inspection of
approved SaaS traffic, unsanctioned file-sharing/GenAI upload blocks, API-mode
CASB public-link remediation, and SIEM shadow-IT telemetry.
Aligned with NIST SP 800-53 SC-7 / AC-4 and CISA Cloud Security Technical Reference.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SAAS_CASB = [
    ("egress_policy", "SWG / NGFW SaaS egress policy profile", "text"),
    ("casb_platform", "Platform (Netskope, Zscaler CASB, Palo Alto Prisma Access, Cloudflare Gateway)", "text"),
    ("tenant_restriction_headers", "Injects Restrict-Access-To-Tenants / X-GoogApps-Allowed-Domains headers", "bool"),
    ("saas_tls_decrypt_active", "Inline TLS decryption enabled for sanctioned SaaS & personal webmail", "bool"),
    ("shadow_storage_genai_blocked", "Unsanctioned file-sharing and unapproved GenAI upload portals blocked", "bool"),
    ("api_casb_public_link_remediate", "API-mode CASB auto-revokes public/anyone-with-link shares on sensitive files", "bool"),
    ("shadow_it_alerts_siem", "Blocked personal-tenant logins and DLP upload blocks streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SaaS CASB & tenant-restriction findings", "text"),
]

_DEMO_CASB = [
    {
        "egress_policy": "prod-swg-saas-tenant-lock",
        "casb_platform": "Palo Alto Prisma Access + Netskope CASB",
        "tenant_restriction_headers": True,
        "saas_tls_decrypt_active": True,
        "shadow_storage_genai_blocked": True,
        "api_casb_public_link_remediate": True,
        "shadow_it_alerts_siem": True,
    },
    {
        "egress_policy": "branch-uninspected-saas-egress",
        "casb_platform": "L4 NAT Firewall Only (No CASB/SWG)",
        "tenant_restriction_headers": False,
        "saas_tls_decrypt_active": False,
        "shadow_storage_genai_blocked": False,
        "api_casb_public_link_remediate": False,
        "shadow_it_alerts_siem": False,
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


def audit_saas_casb_tenant_restrictions(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CASB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tenant_restriction_headers", False):
            risk += 25
            notes.append("Personal M365/Google/GitHub tenant logins allowed (no tenant-restriction headers)")
        if not item.get("saas_tls_decrypt_active", False):
            risk += 25
            notes.append("SaaS traffic bypasses inline TLS inspection (blind to uploads/headers)")
        if not item.get("shadow_storage_genai_blocked", False):
            risk += 20
            notes.append("Unsanctioned file-sharing and unapproved GenAI upload sites permitted")
        if not item.get("api_casb_public_link_remediate", False):
            risk += 15
            notes.append("No API-mode CASB auto-remediation for public sensitive file shares")
        if not item.get("shadow_it_alerts_siem", False):
            risk += 15
            notes.append("Shadow-IT SaaS blocks and DLP events not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "egress_policy": str(item.get("egress_policy", "unknown")),
            "casb_platform": str(item.get("casb_platform", "unknown")),
            "tenant_restriction_headers": bool(item.get("tenant_restriction_headers", False)),
            "saas_tls_decrypt_active": bool(item.get("saas_tls_decrypt_active", False)),
            "shadow_storage_genai_blocked": bool(item.get("shadow_storage_genai_blocked", False)),
            "api_casb_public_link_remediate": bool(item.get("api_casb_public_link_remediate", False)),
            "shadow_it_alerts_siem": bool(item.get("shadow_it_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_saas_casb_tenant_restriction_proxy_header_auditor",
        "standards": ["NIST SP 800-53 SC-7 / AC-4", "CISA Cloud Security Reference"],
        "total_policies": len(results),
        "critical_policies": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SaaS CASB & HTTP Tenant-Restriction Header Enforcement Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Egress Policies Audited:** {report['total_policies']} ({report['critical_policies']} critical)",
        "",
        "| Policy | Platform | Tenant Lock | TLS Decrypt | Block Shadow | API CASB | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['egress_policy']} | {r['casb_platform']} | "
            f"{'Yes' if r['tenant_restriction_headers'] else 'No'} | "
            f"{'Yes' if r['saas_tls_decrypt_active'] else 'No'} | "
            f"{'Yes' if r['shadow_storage_genai_blocked'] else 'No'} | "
            f"{'Yes' if r['api_casb_public_link_remediate'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/saas-casb-tenant-restriction-headers/audit")
async def api_audit_saas_casb(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_saas_casb_tenant_restrictions(body.get("items"))


@router.post("/network/saas-casb-tenant-restriction-headers.md", response_class=PlainTextResponse)
async def md_audit_saas_casb(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_saas_casb_tenant_restrictions(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
