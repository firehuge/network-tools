"""Enterprise SASE / SSE / ZTNA Private-Access Connector HA & Least-Privilege Auditor.

Evaluates enterprise ZTNA/SSE fabrics (Zscaler ZPA, Palo Alto Prisma Access,
Netskope NPA, Cloudflare Access) for N+1 active-active app-connector pairs,
per-app FQDN+port segmentation (zero wildcard /16 grants), continuous device
posture + IdP MFA enforcement, outbound-only TLS 1.3 tunnels, and SIEM alerts.
Aligned with NIST SP 800-207 (Zero Trust Architecture) and CISA ZTMM v2.0.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SASE_ZTNA = [
    ("ztna_segment", "Enterprise SASE / ZTNA private-access app segment or connector group", "text"),
    ("sase_platform", "SASE / SSE Stack (Prisma Access, Zscaler ZPA, Netskope NPA, Cloudflare ZTNA)", "text"),
    ("connector_ha_n_plus_1", "Private-access app connectors deployed in N+1 active-active pairs per site/VPC", "bool"),
    ("per_app_fqdn_port_no_wildcard", "Policies enforce per-app FQDN+port least privilege (zero wildcard CIDR grants)", "bool"),
    ("continuous_posture_idp_mfa", "Every private-app session enforces IdP MFA + continuous EDR device-posture check", "bool"),
    ("outbound_only_tls13_no_inbound", "Connectors establish outbound-only TLS 1.3 tunnels (zero inbound DMZ firewall ports)", "bool"),
    ("ztna_denies_streamed_siem", "ZTNA policy denials, posture failures and connector drops stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SASE / ZTNA private-access connector & policy findings", "text"),
]

_DEMO_SASE = [
    {
        "ztna_segment": "prod-erp-prisma-access-ztna-ha",
        "sase_platform": "Palo Alto Prisma Access ZTNA 2.0 (N+1 Connectors + Per-App FQDN + EDR Posture)",
        "connector_ha_n_plus_1": True,
        "per_app_fqdn_port_no_wildcard": True,
        "continuous_posture_idp_mfa": True,
        "outbound_only_tls13_no_inbound": True,
        "ztna_denies_streamed_siem": True,
    },
    {
        "ztna_segment": "legacy-single-connector-wildcard-cidr",
        "sase_platform": "Single ZTNA Connector (Wildcard /16 Subnet Grant / No Device Posture)",
        "connector_ha_n_plus_1": False,
        "per_app_fqdn_port_no_wildcard": False,
        "continuous_posture_idp_mfa": False,
        "outbound_only_tls13_no_inbound": False,
        "ztna_denies_streamed_siem": False,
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


def audit_sase_sse_ztna_connectors(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SASE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("per_app_fqdn_port_no_wildcard", False):
            risk += 30
            notes.append("Wildcard CIDR/domain ZTNA app segment recreates flat VPN lateral-movement risk")
        if not item.get("continuous_posture_idp_mfa", False):
            risk += 25
            notes.append("Missing continuous device-posture or IdP MFA verification on private-app access")
        if not item.get("connector_ha_n_plus_1", False):
            risk += 20
            notes.append("Single ZTNA app connector creates single point of failure during patching/outage")
        if not item.get("outbound_only_tls13_no_inbound", False):
            risk += 15
            notes.append("Inbound DMZ ports open for remote-access gateway instead of outbound-only ZTNA tunnels")
        if not item.get("ztna_denies_streamed_siem", False):
            risk += 10
            notes.append("ZTNA session denials and connector health events not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ztna_segment": str(item.get("ztna_segment", "unknown")),
            "sase_platform": str(item.get("sase_platform", "unknown")),
            "connector_ha_n_plus_1": bool(item.get("connector_ha_n_plus_1", False)),
            "per_app_fqdn_port_no_wildcard": bool(item.get("per_app_fqdn_port_no_wildcard", False)),
            "continuous_posture_idp_mfa": bool(item.get("continuous_posture_idp_mfa", False)),
            "outbound_only_tls13_no_inbound": bool(item.get("outbound_only_tls13_no_inbound", False)),
            "ztna_denies_streamed_siem": bool(item.get("ztna_denies_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_sase_sse_ztna_private_access_connector_ha_auditor",
        "standards": ["NIST SP 800-207 (Zero Trust)", "CISA ZTMM v2.0"],
        "total_segments": len(results),
        "critical_segments": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SASE / SSE / ZTNA Private-Access Connector HA & Least-Privilege Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **ZTNA Segments Audited:** {report['total_segments']} ({report['critical_segments']} critical)",
        "",
        "| ZTNA Segment | Platform | N+1 HA | Per-App FQDN | Posture+MFA | Outbound-Only | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ztna_segment']} | {r['sase_platform']} | "
            f"{'Yes' if r['connector_ha_n_plus_1'] else 'No'} | "
            f"{'Yes' if r['per_app_fqdn_port_no_wildcard'] else 'No'} | "
            f"{'Yes' if r['continuous_posture_idp_mfa'] else 'No'} | "
            f"{'Yes' if r['outbound_only_tls13_no_inbound'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sase-sse-ztna-connector-ha/audit")
async def api_audit_sase_ztna(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sase_sse_ztna_connectors(body.get("items"))


@router.post("/network/sase-sse-ztna-connector-ha.md", response_class=PlainTextResponse)
async def md_audit_sase_ztna(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sase_sse_ztna_connectors(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
