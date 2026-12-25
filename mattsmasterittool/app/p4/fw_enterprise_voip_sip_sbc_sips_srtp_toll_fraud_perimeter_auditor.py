"""Enterprise VoIP / UCaaS SIP Trunk, SBC, SIPS/SRTP & Toll-Fraud Auditor.

Evaluates telephony perimeters (Cisco CUBE, AudioCodes Mediant, Ribbon SBC,
Teams Direct Routing) for isolated Voice DMZ SBC termination, SIPS (TLS) +
SRTP media encryption, SIP ALG disabled on perimeter firewalls, international
toll-fraud geo-blocking/rate-limits, and SIEM SIP-flood/brute-force alerting.
Aligned with NIST SP 800-58 VoIP Security & CISA Telephony Hardening Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_VOIP_SBC = [
    ("voip_sbc_cluster", "Enterprise VoIP/UCaaS Session Border Controller or SIP trunk cluster", "text"),
    ("telephony_stack", "Telephony Stack (Cisco CUBE, AudioCodes Mediant, Ribbon SBC, Teams Direct Routing)", "text"),
    ("sbc_isolated_voice_dmz", "All SIP trunks terminate on hardened SBC in isolated Voice DMZ (zero direct PBX exposure)", "bool"),
    ("sips_tls_srtp_enforced", "SIPS (TLS 1.2+/5061) signaling and SRTP media encryption enforced end-to-end", "bool"),
    ("perimeter_sip_alg_disabled", "Legacy firewall SIP ALG disabled to prevent signaling corruption and pinhole bypass", "bool"),
    ("toll_fraud_geoblock_ratelimit", "International toll-fraud geo-blocking, concurrent-call caps and CPS rate-limits active", "bool"),
    ("sip_bruteforce_flood_siem", "SIP REGISTER brute-force, INVITE floods and anomalous international calls alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified VoIP/SBC SIPS, SRTP & toll-fraud perimeter security findings", "text"),
]

_DEMO_VOIP = [
    {
        "voip_sbc_cluster": "prod-audiocodes-sbc-voice-dmz-ha",
        "telephony_stack": "AudioCodes Mediant HA (Isolated Voice DMZ + SIPS/SRTP + Geo-Blocked Toll-Fraud)",
        "sbc_isolated_voice_dmz": True,
        "sips_tls_srtp_enforced": True,
        "perimeter_sip_alg_disabled": True,
        "toll_fraud_geoblock_ratelimit": True,
        "sip_bruteforce_flood_siem": True,
    },
    {
        "voip_sbc_cluster": "legacy-pbx-udp5060-cleartext-rtp",
        "telephony_stack": "Direct Exposed PBX (UDP/5060 Cleartext SIP / Unencrypted RTP / Open Intl Dialing)",
        "sbc_isolated_voice_dmz": False,
        "sips_tls_srtp_enforced": False,
        "perimeter_sip_alg_disabled": False,
        "toll_fraud_geoblock_ratelimit": False,
        "sip_bruteforce_flood_siem": False,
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
        if not item.get("sbc_isolated_voice_dmz", False):
            risk += 30
            notes.append("Direct internet-exposed PBX without Voice-DMZ SBC invites SIP takeover & lateral pivot")
        if not item.get("sips_tls_srtp_enforced", False):
            risk += 25
            notes.append("Cleartext UDP/5060 SIP and unencrypted RTP permit voice eavesdropping & credential theft")
        if not item.get("toll_fraud_geoblock_ratelimit", False):
            risk += 20
            notes.append("Missing international toll-fraud caps/geo-blocks risks massive overnight carrier bills")
        if not item.get("perimeter_sip_alg_disabled", False):
            risk += 15
            notes.append("Firewall SIP ALG enabled causes dynamic pinhole abuse and breaks TLS signaling")
        if not item.get("sip_bruteforce_flood_siem", False):
            risk += 10
            notes.append("SIP brute-force, INVITE floods and toll-fraud anomalies not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "voip_sbc_cluster": str(item.get("voip_sbc_cluster", "unknown")),
            "telephony_stack": str(item.get("telephony_stack", "unknown")),
            "sbc_isolated_voice_dmz": bool(item.get("sbc_isolated_voice_dmz", False)),
            "sips_tls_srtp_enforced": bool(item.get("sips_tls_srtp_enforced", False)),
            "perimeter_sip_alg_disabled": bool(item.get("perimeter_sip_alg_disabled", False)),
            "toll_fraud_geoblock_ratelimit": bool(item.get("toll_fraud_geoblock_ratelimit", False)),
            "sip_bruteforce_flood_siem": bool(item.get("sip_bruteforce_flood_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_voip_sip_sbc_sips_srtp_toll_fraud_perimeter_auditor",
        "standards": ["NIST SP 800-58 VoIP Security", "CISA Telephony Hardening Guidance"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise VoIP / UCaaS SIP Trunk, SBC, SIPS/SRTP & Toll-Fraud Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SBC Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| SBC Cluster | Stack | Voice DMZ | SIPS/SRTP | No SIP ALG | Toll-Fraud | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['voip_sbc_cluster']} | {r['telephony_stack']} | "
            f"{'Yes' if r['sbc_isolated_voice_dmz'] else 'No'} | "
            f"{'Yes' if r['sips_tls_srtp_enforced'] else 'No'} | "
            f"{'Yes' if r['perimeter_sip_alg_disabled'] else 'No'} | "
            f"{'Yes' if r['toll_fraud_geoblock_ratelimit'] else 'No'} | {r['grade']} | {r['findings']} |"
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
