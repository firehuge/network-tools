"""Enterprise VoIP / SIP Trunking SBC, SIPS-TLS/SRTP & Toll-Fraud Shield Auditor.

Evaluates Session Border Controllers (Oracle Acme Packet, Ribbon SBC,
AudioCodes, Cisco CUBE) for SIPS-TLS signaling & SRTP media encryption,
isolated Voice VLAN firewall rules, international toll-fraud rate caps,
authenticated carrier peering (zero open UDP/5060), and SIEM SIP alerting.
Aligned with NIST SP 800-58 (VoIP Security) and DISA UC/VoIP STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_VOIP_SBC = [
    ("sbc_cluster", "Enterprise Session Border Controller (SBC) or SIP trunk cluster", "text"),
    ("sbc_vendor", "SBC Platform (Oracle Acme Packet, Ribbon, AudioCodes, Cisco CUBE)", "text"),
    ("sips_tls_and_srtp_enforced", "SIP signaling uses TLS (SIPS) and RTP voice media encrypted with SRTP", "bool"),
    ("zero_open_udp5060_internet", "No open UDP/5060 SIP ports exposed to untrusted internet (carrier IP/mTLS pinned)", "bool"),
    ("voice_vlan_firewall_isolated", "Voice VLAN isolated by firewall from user/guest LANs to prevent eavesdropping", "bool"),
    ("toll_fraud_caps_active", "International dialing blocks, CPS limits and call-spend toll-fraud caps enforced", "bool"),
    ("sip_flood_fraud_siem", "SIP registration floods, unauthorized INVITEs & toll-fraud triggers sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified VoIP SBC, SIPS/SRTP & toll-fraud findings", "text"),
]

_DEMO_VOIP = [
    {
        "sbc_cluster": "prod-cube-ha-sips-carrier-01",
        "sbc_vendor": "Cisco CUBE HA (mTLS SIP Trunk + SRTP + Toll-Fraud Caps)",
        "sips_tls_and_srtp_enforced": True,
        "zero_open_udp5060_internet": True,
        "voice_vlan_firewall_isolated": True,
        "toll_fraud_caps_active": True,
        "sip_flood_fraud_siem": True,
    },
    {
        "sbc_cluster": "legacy-pbx-open-udp5060",
        "sbc_vendor": "Cleartext SIP PBX (UDP/5060 Exposed / No International Call Caps)",
        "sips_tls_and_srtp_enforced": False,
        "zero_open_udp5060_internet": False,
        "voice_vlan_firewall_isolated": False,
        "toll_fraud_caps_active": False,
        "sip_flood_fraud_siem": False,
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


def audit_voip_sbc_sips_srtp_toll_fraud(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_VOIP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_open_udp5060_internet", False):
            risk += 30
            notes.append("SIP UDP/5060 exposed directly to internet (high SIP brute-force & scanner risk)")
        if not item.get("toll_fraud_caps_active", False):
            risk += 25
            notes.append("No international call blocks or CPS toll-fraud caps (severe financial exposure)")
        if not item.get("sips_tls_and_srtp_enforced", False):
            risk += 20
            notes.append("Cleartext SIP/RTP allows voice eavesdropping and credential interception")
        if not item.get("voice_vlan_firewall_isolated", False):
            risk += 15
            notes.append("Voice VLAN lacks firewall isolation from workstation/guest subnets")
        if not item.get("sip_flood_fraud_siem", False):
            risk += 10
            notes.append("SIP INVITE floods and toll-fraud anomalies not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sbc_cluster": str(item.get("sbc_cluster", "unknown")),
            "sbc_vendor": str(item.get("sbc_vendor", "unknown")),
            "sips_tls_and_srtp_enforced": bool(item.get("sips_tls_and_srtp_enforced", False)),
            "zero_open_udp5060_internet": bool(item.get("zero_open_udp5060_internet", False)),
            "voice_vlan_firewall_isolated": bool(item.get("voice_vlan_firewall_isolated", False)),
            "toll_fraud_caps_active": bool(item.get("toll_fraud_caps_active", False)),
            "sip_flood_fraud_siem": bool(item.get("sip_flood_fraud_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_voip_sip_sbc_srtp_tls_toll_fraud_perimeter_auditor",
        "standards": ["NIST SP 800-58 (VoIP Security)", "DISA UC/VoIP STIG"],
        "total_sbcs": len(results),
        "critical_sbcs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise VoIP / SIP Trunking SBC, SIPS-TLS/SRTP & Toll-Fraud Shield Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SBC Clusters Audited:** {report['total_sbcs']} ({report['critical_sbcs']} critical)",
        "",
        "| SBC Cluster | Vendor | SIPS/SRTP | No 5060 | Voice Iso | Toll Caps | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sbc_cluster']} | {r['sbc_vendor']} | "
            f"{'Yes' if r['sips_tls_and_srtp_enforced'] else 'No'} | "
            f"{'Yes' if r['zero_open_udp5060_internet'] else 'No'} | "
            f"{'Yes' if r['voice_vlan_firewall_isolated'] else 'No'} | "
            f"{'Yes' if r['toll_fraud_caps_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/voip-sbc-sips-srtp-toll-fraud/audit")
async def api_audit_voip_sbc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_voip_sbc_sips_srtp_toll_fraud(body.get("items"))


@router.post("/network/voip-sbc-sips-srtp-toll-fraud.md", response_class=PlainTextResponse)
async def md_audit_voip_sbc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_voip_sbc_sips_srtp_toll_fraud(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
