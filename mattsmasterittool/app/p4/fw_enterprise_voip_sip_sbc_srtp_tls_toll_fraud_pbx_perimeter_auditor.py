"""Enterprise VoIP / SIP Session Border Controller (SBC) SRTP/TLS & Toll-Fraud Auditor.

Evaluates enterprise SIP/VoIP SBCs (Ribbon, AudioCodes, Cisco CUBE) for
mandatory SIP-TLS (5061) + SRTP media encryption (blocking cleartext UDP 5060),
strict carrier-trunk IP allowlisting & mTLS peer auth, active toll-fraud /
international-call velocity caps, strict Voice-VLAN segmentation from corporate
data networks, and SIEM SIP-brute-force/toll-fraud alerting.
Aligned with NIST SP 800-58 VoIP Security & DISA VoIP/SIP STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_VOIP_SBC = [
    ("sbc_voice_perimeter", "Enterprise VoIP / SIP Session Border Controller (SBC) perimeter", "text"),
    ("sbc_platform_stack", "SBC Stack (Ribbon SBC 5400, AudioCodes Mediant, Cisco CUBE + Teams Direct Routing)", "text"),
    ("sip_tls_srtp_media_enforced", "SIP-TLS (5061) signaling & SRTP AES-256 media encryption enforced (cleartext 5060 off)", "bool"),
    ("carrier_trunk_ip_mtls_allowlist", "SIP trunks enforce strict carrier-IP ACLs & mTLS certificate authentication", "bool"),
    ("toll_fraud_intl_velocity_caps", "Real-time international toll-fraud velocity caps & rogue SIP-registration blocks active", "bool"),
    ("voice_vlan_isolated_from_data", "Voice VLAN isolated from user data/guest VLANs with SIP-ALG disabled on transit FWs", "bool"),
    ("sip_bruteforce_tollfraud_siem", "SIP 401/403 registration floods, toll-fraud triggers & trunk anomalies alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified VoIP / SIP SBC SRTP/TLS & toll-fraud perimeter findings", "text"),
]

_DEMO_SBC = [
    {
        "sbc_voice_perimeter": "prod-ribbon-sbc-tls-srtp-direct-routing",
        "sbc_platform_stack": "Ribbon SBC 5400 HA (SIP-TLS 5061 + SRTP + Carrier mTLS + Toll-Fraud Caps)",
        "sip_tls_srtp_media_enforced": True,
        "carrier_trunk_ip_mtls_allowlist": True,
        "toll_fraud_intl_velocity_caps": True,
        "voice_vlan_isolated_from_data": True,
        "sip_bruteforce_tollfraud_siem": True,
    },
    {
        "sbc_voice_perimeter": "legacy-open-udp5060-pbx-no-toll-caps",
        "sbc_platform_stack": "Internet-Exposed PBX UDP 5060 (Cleartext RTP / No Carrier ACL / No Toll Caps)",
        "sip_tls_srtp_media_enforced": False,
        "carrier_trunk_ip_mtls_allowlist": False,
        "toll_fraud_intl_velocity_caps": False,
        "voice_vlan_isolated_from_data": False,
        "sip_bruteforce_tollfraud_siem": False,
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


def audit_voip_sip_sbc_srtp_tls_tollfraud(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SBC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("carrier_trunk_ip_mtls_allowlist", False):
            risk += 30
            notes.append("Open internet SIP port without carrier IP/mTLS allowlists invites automated SIPVicious takeover")
        if not item.get("sip_tls_srtp_media_enforced", False):
            risk += 25
            notes.append("Cleartext SIP UDP 5060 & unencrypted RTP allow trivial wiretap capture of executive/customer calls")
        if not item.get("toll_fraud_intl_velocity_caps", False):
            risk += 20
            notes.append("Missing international toll-fraud velocity caps can incur tens of thousands in overnight carrier charges")
        if not item.get("voice_vlan_isolated_from_data", False):
            risk += 15
            notes.append("Flat voice/data VLANs let compromised PCs sniff VoIP calls or pivot through desk phones")
        if not item.get("sip_bruteforce_tollfraud_siem", False):
            risk += 10
            notes.append("SIP registration brute-force and toll-fraud spike alerts not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sbc_voice_perimeter": str(item.get("sbc_voice_perimeter", "unknown")),
            "sbc_platform_stack": str(item.get("sbc_platform_stack", "unknown")),
            "sip_tls_srtp_media_enforced": bool(item.get("sip_tls_srtp_media_enforced", False)),
            "carrier_trunk_ip_mtls_allowlist": bool(item.get("carrier_trunk_ip_mtls_allowlist", False)),
            "toll_fraud_intl_velocity_caps": bool(item.get("toll_fraud_intl_velocity_caps", False)),
            "voice_vlan_isolated_from_data": bool(item.get("voice_vlan_isolated_from_data", False)),
            "sip_bruteforce_tollfraud_siem": bool(item.get("sip_bruteforce_tollfraud_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_voip_sip_sbc_srtp_tls_toll_fraud_pbx_perimeter_auditor",
        "standards": ["NIST SP 800-58 VoIP Security", "DISA VoIP/SIP STIG"],
        "total_perimeters": len(results),
        "critical_perimeters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise VoIP / SIP Session Border Controller (SBC) SRTP/TLS & Toll-Fraud Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SBC Perimeters Audited:** {report['total_perimeters']} ({report['critical_perimeters']} critical)",
        "",
        "| SBC Perimeter | Stack | SIP-TLS/SRTP | Carrier ACL | Toll Caps | Voice VLAN | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sbc_voice_perimeter']} | {r['sbc_platform_stack']} | "
            f"{'Yes' if r['sip_tls_srtp_media_enforced'] else 'No'} | "
            f"{'Yes' if r['carrier_trunk_ip_mtls_allowlist'] else 'No'} | "
            f"{'Yes' if r['toll_fraud_intl_velocity_caps'] else 'No'} | "
            f"{'Yes' if r['voice_vlan_isolated_from_data'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/voip-sip-sbc-srtp-tls-tollfraud-sec/audit")
async def api_audit_voip_sbc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_voip_sip_sbc_srtp_tls_tollfraud(body.get("items"))


@router.post("/network/voip-sip-sbc-srtp-tls-tollfraud-sec.md", response_class=PlainTextResponse)
async def md_audit_voip_sbc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_voip_sip_sbc_srtp_tls_tollfraud(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
