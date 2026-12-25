"""Enterprise UC / SIP Trunk SBC TLS+SRTP & Toll-Fraud Perimeter Auditor.

Evaluates Session Border Controllers and voice VLAN perimeters for SIP-over-TLS
1.3 + SRTP media encryption, disabled perimeter SIP ALG, international toll-fraud
call-velocity caps, voice-VLAN ACL isolation, and SIP INVITE flood SIEM alerts.
Aligned with NIST SP 800-58 (VoIP Security) and CISA UC Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_UC_SBC = [
    ("sbc_cluster", "Session Border Controller or SIP trunk perimeter name", "text"),
    ("sbc_vendor", "Vendor (AudioCodes, Oracle ACME, Cisco CUBE, Ribbon SBC)", "text"),
    ("sip_tls13_srtp_enforced", "SIP signaling uses TLS 1.3 and RTP media enforces SRTP encryption", "bool"),
    ("firewall_sip_alg_disabled", "Perimeter firewall SIP ALG disabled to prevent pinhole hijacking", "bool"),
    ("toll_fraud_velocity_caps", "SBC enforces international destination blocks and call-velocity caps", "bool"),
    ("voice_vlan_acl_isolated", "Voice VLAN isolated with ACLs allowing only CUCM/SBC signaling/media", "bool"),
    ("sip_flood_alerts_siem", "SIP scanner, REGISTER brute-force and INVITE floods alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified UC / SIP SBC security findings", "text"),
]

_DEMO_UC_SBC = [
    {
        "sbc_cluster": "prod-cube-teams-direct-routing",
        "sbc_vendor": "Cisco CUBE + Teams Direct Routing",
        "sip_tls13_srtp_enforced": True,
        "firewall_sip_alg_disabled": True,
        "toll_fraud_velocity_caps": True,
        "voice_vlan_acl_isolated": True,
        "sip_flood_alerts_siem": True,
    },
    {
        "sbc_cluster": "branch-pbx-udp5060-cleartext",
        "sbc_vendor": "Legacy UDP/5060 SIP PBX",
        "sip_tls13_srtp_enforced": False,
        "firewall_sip_alg_disabled": False,
        "toll_fraud_velocity_caps": False,
        "voice_vlan_acl_isolated": False,
        "sip_flood_alerts_siem": False,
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


def audit_uc_sip_sbc_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_UC_SBC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("sip_tls13_srtp_enforced", False):
            risk += 25
            notes.append("SIP signaling or RTP voice media traverses trunk in cleartext")
        if not item.get("firewall_sip_alg_disabled", False):
            risk += 15
            notes.append("Perimeter firewall SIP ALG enabled (dynamic pinhole hijacking risk)")
        if not item.get("toll_fraud_velocity_caps", False):
            risk += 25
            notes.append("SBC lacks international toll-fraud blocking and call-velocity caps")
        if not item.get("voice_vlan_acl_isolated", False):
            risk += 20
            notes.append("Voice VLAN lacks strict ACL isolation from corporate data subnets")
        if not item.get("sip_flood_alerts_siem", False):
            risk += 15
            notes.append("SIP REGISTER brute-force and INVITE floods not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sbc_cluster": str(item.get("sbc_cluster", "unknown")),
            "sbc_vendor": str(item.get("sbc_vendor", "unknown")),
            "sip_tls13_srtp_enforced": bool(item.get("sip_tls13_srtp_enforced", False)),
            "firewall_sip_alg_disabled": bool(item.get("firewall_sip_alg_disabled", False)),
            "toll_fraud_velocity_caps": bool(item.get("toll_fraud_velocity_caps", False)),
            "voice_vlan_acl_isolated": bool(item.get("voice_vlan_acl_isolated", False)),
            "sip_flood_alerts_siem": bool(item.get("sip_flood_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_voip_uc_sbc_tls_srtp_toll_fraud_auditor",
        "standards": ["NIST SP 800-58 (VoIP)", "CISA UC Hardening"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise UC / SIP Trunk SBC TLS+SRTP & Toll-Fraud Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SBC Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| SBC Cluster | Vendor | TLS+SRTP | No ALG | Toll Caps | Voice ACL | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sbc_cluster']} | {r['sbc_vendor']} | "
            f"{'Yes' if r['sip_tls13_srtp_enforced'] else 'No'} | "
            f"{'Yes' if r['firewall_sip_alg_disabled'] else 'No'} | "
            f"{'Yes' if r['toll_fraud_velocity_caps'] else 'No'} | "
            f"{'Yes' if r['voice_vlan_acl_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/uc-sip-sbc-tls-srtp-toll-fraud/audit")
async def api_audit_uc_sbc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_uc_sip_sbc_perimeter(body.get("items"))


@router.post("/network/uc-sip-sbc-tls-srtp-toll-fraud.md", response_class=PlainTextResponse)
async def md_audit_uc_sbc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_uc_sip_sbc_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
