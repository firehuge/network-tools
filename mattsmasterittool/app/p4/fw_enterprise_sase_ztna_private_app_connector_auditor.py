"""Enterprise SASE / ZTNA Private-App Connector & Device-Posture Gate Auditor.

Evaluates SASE/ZTNA private-access deployments (Zscaler ZPA, Palo Alto Prisma
Access, Netskope NPA, Cloudflare Access) for outbound-only connector tunnels,
per-app least-privilege FQDN/port segmentation, continuous EDR/MDM device
posture gating, short-lived IdP session re-auth, and SIEM session logging.
Aligned with NIST SP 800-207 (Zero Trust Architecture) and CISA ZTMM v2.0.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SASE_ZTNA = [
    ("ztna_segment", "Enterprise SASE / ZTNA private-app connector group or segment", "text"),
    ("sase_vendor", "Platform (Zscaler ZPA, Prisma Access, Netskope NPA, Cloudflare Access)", "text"),
    ("outbound_only_connectors", "App connectors dial outbound over TLS only (zero inbound WAN firewall ports)", "bool"),
    ("per_app_fqdn_least_priv", "Access policies scoped to exact FQDN & TCP port (no wildcard subnet grants)", "bool"),
    ("continuous_edr_device_posture", "Continuous EDR/MDM health & disk-encryption posture verified per session", "bool"),
    ("short_idp_reauth_enforced", "Short-lived SSO/MFA session timeouts enforced for privileged private apps", "bool"),
    ("ztna_sessions_streamed_siem", "User-to-app ZTNA sessions, posture denials and connector drops sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SASE / ZTNA private-app connector findings", "text"),
]

_DEMO_ZTNA = [
    {
        "ztna_segment": "prod-erp-zpa-connectors-us",
        "sase_vendor": "Zscaler ZPA + CrowdStrike Device Posture",
        "outbound_only_connectors": True,
        "per_app_fqdn_least_priv": True,
        "continuous_edr_device_posture": True,
        "short_idp_reauth_enforced": True,
        "ztna_sessions_streamed_siem": True,
    },
    {
        "ztna_segment": "legacy-wildcard-cidr-ztna",
        "sase_vendor": "Flat-Subnet Remote Access Connector (No Posture)",
        "outbound_only_connectors": False,
        "per_app_fqdn_least_priv": False,
        "continuous_edr_device_posture": False,
        "short_idp_reauth_enforced": False,
        "ztna_sessions_streamed_siem": False,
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


def audit_sase_ztna_connectors(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ZTNA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("outbound_only_connectors", False):
            risk += 25
            notes.append("Private-app connector exposes inbound WAN listeners instead of outbound-only dials")
        if not item.get("per_app_fqdn_least_priv", False):
            risk += 25
            notes.append("ZTNA policy grants broad CIDR/wildcard access instead of per-app FQDN+port")
        if not item.get("continuous_edr_device_posture", False):
            risk += 20
            notes.append("Missing continuous EDR/MDM device-posture check on private-app access")
        if not item.get("short_idp_reauth_enforced", False):
            risk += 15
            notes.append("Privileged ZTNA apps allow long-lived tokens without periodic MFA re-auth")
        if not item.get("ztna_sessions_streamed_siem", False):
            risk += 15
            notes.append("ZTNA session and posture-denial logs not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ztna_segment": str(item.get("ztna_segment", "unknown")),
            "sase_vendor": str(item.get("sase_vendor", "unknown")),
            "outbound_only_connectors": bool(item.get("outbound_only_connectors", False)),
            "per_app_fqdn_least_priv": bool(item.get("per_app_fqdn_least_priv", False)),
            "continuous_edr_device_posture": bool(item.get("continuous_edr_device_posture", False)),
            "short_idp_reauth_enforced": bool(item.get("short_idp_reauth_enforced", False)),
            "ztna_sessions_streamed_siem": bool(item.get("ztna_sessions_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_sase_ztna_private_app_connector_auditor",
        "standards": ["NIST SP 800-207 (Zero Trust)", "CISA ZTMM v2.0"],
        "total_segments": len(results),
        "critical_segments": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SASE / ZTNA Private-App Connector & Device-Posture Gate Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **ZTNA Segments Audited:** {report['total_segments']} ({report['critical_segments']} critical)",
        "",
        "| Segment | Vendor | Outbound Only | Per-App FQDN | EDR Posture | Short Re-Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ztna_segment']} | {r['sase_vendor']} | "
            f"{'Yes' if r['outbound_only_connectors'] else 'No'} | "
            f"{'Yes' if r['per_app_fqdn_least_priv'] else 'No'} | "
            f"{'Yes' if r['continuous_edr_device_posture'] else 'No'} | "
            f"{'Yes' if r['short_idp_reauth_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sase-ztna-private-app-connector/audit")
async def api_audit_sase_ztna(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sase_ztna_connectors(body.get("items"))


@router.post("/network/sase-ztna-private-app-connector.md", response_class=PlainTextResponse)
async def md_audit_sase_ztna(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sase_ztna_connectors(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
