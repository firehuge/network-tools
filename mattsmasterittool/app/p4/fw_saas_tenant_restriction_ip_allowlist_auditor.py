"""Enterprise SaaS Tenant-Restriction Headers & Static-Egress IP Allowlist Auditor.

Evaluates SWG/NGFW SaaS controls for HTTP Tenant-Restriction header injection
(blocking personal/consumer tenant uploads), static corporate egress IP allowlists
in IdP/SaaS Conditional Access, shadow OAuth app blocking, and session token lock.
Aligned with CISA SCuBA, NIST SP 800-53 AC-4, and CIS v8 13.7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SAAS_TENANT = [
    ("saas_app", "Enterprise SaaS application name", "text"),
    ("enforcement_gateway", "SWG/NGFW enforcing tenant headers", "text"),
    ("tenant_header_injected", "HTTP Tenant-Restriction headers block personal/external tenants", "bool"),
    ("static_egress_ip_locked", "SaaS/IdP login restricted to corporate static SASE/NGFW IPs", "bool"),
    ("shadow_oauth_blocked", "Unsanctioned OAuth third-party app consent blocked", "bool"),
    ("personal_upload_dlp", "Consumer cloud storage upload blocked by inline DLP", "bool"),
    ("continuous_session_eval", "Continuous Access Evaluation / token IP binding enabled", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SaaS tenant-control findings", "text"),
]

_DEMO_SAAS = [
    {
        "saas_app": "Enterprise Cloud Suite & Git",
        "enforcement_gateway": "Prisma Access SWG",
        "tenant_header_injected": True,
        "static_egress_ip_locked": True,
        "shadow_oauth_blocked": True,
        "personal_upload_dlp": True,
        "continuous_session_eval": True,
    },
    {
        "saas_app": "Analytics Data Warehouse SaaS",
        "enforcement_gateway": "Uninspected Direct Egress",
        "tenant_header_injected": False,
        "static_egress_ip_locked": False,
        "shadow_oauth_blocked": False,
        "personal_upload_dlp": False,
        "continuous_session_eval": False,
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


def audit_saas_tenant_restriction(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SAAS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tenant_header_injected", False):
            risk += 25
            notes.append("Personal/consumer SaaS tenants reachable (enable Tenant-Restriction headers)")
        if not item.get("static_egress_ip_locked", False):
            risk += 25
            notes.append("SaaS accepts logins from arbitrary IPs instead of corporate static egress")
        if not item.get("shadow_oauth_blocked", False):
            risk += 20
            notes.append("Unsanctioned third-party OAuth app grants permitted")
        if not item.get("personal_upload_dlp", False):
            risk += 15
            notes.append("Missing inline DLP block for personal cloud uploads")
        if not item.get("continuous_session_eval", False):
            risk += 15
            notes.append("Session tokens not IP-bound or evaluated continuously")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "saas_app": str(item.get("saas_app", "unknown")),
            "enforcement_gateway": str(item.get("enforcement_gateway", "unknown")),
            "tenant_header_injected": bool(item.get("tenant_header_injected", False)),
            "static_egress_ip_locked": bool(item.get("static_egress_ip_locked", False)),
            "shadow_oauth_blocked": bool(item.get("shadow_oauth_blocked", False)),
            "personal_upload_dlp": bool(item.get("personal_upload_dlp", False)),
            "continuous_session_eval": bool(item.get("continuous_session_eval", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_saas_tenant_restriction_ip_allowlist_auditor",
        "standards": ["CISA SCuBA", "NIST SP 800-53 AC-4", "CIS v8 13.7"],
        "total_apps": len(results),
        "critical_apps": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SaaS Tenant-Restriction & Static-Egress IP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SaaS Apps Audited:** {report['total_apps']} ({report['critical_apps']} critical)",
        "",
        "| SaaS App | Gateway | Tenant Header | Static IP | OAuth Lock | DLP Upload | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['saas_app']} | {r['enforcement_gateway']} | "
            f"{'Yes' if r['tenant_header_injected'] else 'No'} | "
            f"{'Yes' if r['static_egress_ip_locked'] else 'No'} | "
            f"{'Yes' if r['shadow_oauth_blocked'] else 'No'} | "
            f"{'Yes' if r['personal_upload_dlp'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/saas-tenant-restriction-ip-lock/audit")
async def api_audit_saas_tenant(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_saas_tenant_restriction(body.get("items"))


@router.post("/network/saas-tenant-restriction-ip-lock.md", response_class=PlainTextResponse)
async def md_audit_saas_tenant(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_saas_tenant_restriction(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
