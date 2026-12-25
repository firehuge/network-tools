"""Enterprise SASE / SSE ZTNA Private-App Connector, Posture & Inline DLP Auditor.

Evaluates cloud-delivered ZTNA/SSE fabrics (Zscaler ZPA, Palo Alto Prisma
Access, Netskope) for outbound-only App Connectors (zero inbound FW holes),
continuous endpoint EDR/posture verification per app session, least-privilege
per-app micro-tunnels (zero broad /16 subnet ZTNA grants), inline SaaS/GenAI
DLP blocking source-code/PII exfil, and SIEM posture-fail/DLP-block alerting.
Aligned with NIST SP 800-207 Zero Trust Architecture & CISA ZTMM v2.0.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SASE_ZTNA = [
    ("sase_ztna_tenant", "Enterprise SASE / SSE ZTNA tenant or private-app connector fabric", "text"),
    ("sase_sse_stack", "SASE/SSE Stack (Zscaler ZPA/ZIA, Palo Alto Prisma Access, Netskope, Cloudflare Access)", "text"),
    ("outbound_only_app_connectors", "Private App Connectors use outbound-only mTLS tunnels with zero inbound firewall ports", "bool"),
    ("continuous_edr_device_posture", "Continuous device-posture & CrowdStrike/Defender EDR health verified on every app session", "bool"),
    ("per_app_microtunnel_no_cidr16", "Least-privilege FQDN/port per-app access enforced (zero broad /16 network-level grants)", "bool"),
    ("inline_saas_genai_dlp_enforced", "Inline SSE DLP inspects & blocks sensitive source-code, PII & shadow-GenAI uploads", "bool"),
    ("ztna_posture_dlp_block_siem", "ZTNA posture-check denials, connector drops and inline DLP blocks stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SASE/SSE ZTNA private-app connector, posture & inline DLP findings", "text"),
]

_DEMO_SASE = [
    {
        "sase_ztna_tenant": "prod-zscaler-zpa-prisma-ztna-dlp",
        "sase_sse_stack": "Zscaler ZPA + ZIA (Outbound Connectors + Continuous EDR Posture + Per-App + GenAI DLP)",
        "outbound_only_app_connectors": True,
        "continuous_edr_device_posture": True,
        "per_app_microtunnel_no_cidr16": True,
        "inline_saas_genai_dlp_enforced": True,
        "ztna_posture_dlp_block_siem": True,
    },
    {
        "sase_ztna_tenant": "legacy-ztna-broad-cidr16-no-edr-dlp",
        "sase_sse_stack": "Basic Cloud ZTNA (Broad /16 Subnet Rules / No EDR Posture Check / No Inline DLP)",
        "outbound_only_app_connectors": False,
        "continuous_edr_device_posture": False,
        "per_app_microtunnel_no_cidr16": False,
        "inline_saas_genai_dlp_enforced": False,
        "ztna_posture_dlp_block_siem": False,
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


def audit_sase_sse_ztna_connector_dlp(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SASE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("per_app_microtunnel_no_cidr16", False):
            risk += 30
            notes.append("Broad /16 subnet ZTNA rules recreate legacy flat-VPN lateral-movement risk")
        if not item.get("continuous_edr_device_posture", False):
            risk += 25
            notes.append("Missing continuous EDR/posture verification allows compromised or unmanaged devices into private apps")
        if not item.get("outbound_only_app_connectors", False):
            risk += 20
            notes.append("Exposing inbound firewall ports for remote access increases zero-day edge exploitation surface")
        if not item.get("inline_saas_genai_dlp_enforced", False):
            risk += 15
            notes.append("Missing inline SaaS/GenAI DLP allows silent exfiltration of proprietary code and regulated PII")
        if not item.get("ztna_posture_dlp_block_siem", False):
            risk += 10
            notes.append("ZTNA posture denials and inline DLP incidents not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sase_ztna_tenant": str(item.get("sase_ztna_tenant", "unknown")),
            "sase_sse_stack": str(item.get("sase_sse_stack", "unknown")),
            "outbound_only_app_connectors": bool(item.get("outbound_only_app_connectors", False)),
            "continuous_edr_device_posture": bool(item.get("continuous_edr_device_posture", False)),
            "per_app_microtunnel_no_cidr16": bool(item.get("per_app_microtunnel_no_cidr16", False)),
            "inline_saas_genai_dlp_enforced": bool(item.get("inline_saas_genai_dlp_enforced", False)),
            "ztna_posture_dlp_block_siem": bool(item.get("ztna_posture_dlp_block_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_sase_sse_ztna_private_app_connector_posture_dlp_auditor",
        "standards": ["NIST SP 800-207 Zero Trust Architecture", "CISA ZTMM v2.0"],
        "total_tenants": len(results),
        "critical_tenants": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SASE / SSE ZTNA Private-App Connector, Posture & Inline DLP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SASE/ZTNA Tenants Audited:** {report['total_tenants']} ({report['critical_tenants']} critical)",
        "",
        "| SASE Tenant | Stack | Outbound | EDR Posture | Per-App | GenAI DLP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sase_ztna_tenant']} | {r['sase_sse_stack']} | "
            f"{'Yes' if r['outbound_only_app_connectors'] else 'No'} | "
            f"{'Yes' if r['continuous_edr_device_posture'] else 'No'} | "
            f"{'Yes' if r['per_app_microtunnel_no_cidr16'] else 'No'} | "
            f"{'Yes' if r['inline_saas_genai_dlp_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sase-sse-ztna-connector-dlp-sec/audit")
async def api_audit_sase_ztna(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sase_sse_ztna_connector_dlp(body.get("items"))


@router.post("/network/sase-sse-ztna-connector-dlp-sec.md", response_class=PlainTextResponse)
async def md_audit_sase_ztna(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sase_sse_ztna_connector_dlp(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
