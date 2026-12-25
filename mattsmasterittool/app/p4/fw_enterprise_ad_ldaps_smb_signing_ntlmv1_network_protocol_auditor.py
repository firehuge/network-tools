"""Enterprise Internal Network SMB Signing, LDAPS & NTLMv1/LLMNR Protocol Auditor.

Evaluates internal AD/Windows network segments for zero SMBv1 and mandatory
SMBv3 signing/encryption, LDAPS (636) + channel-binding/signing (zero cleartext
TCP/389 binds), NTLMv1 disabled in favor of Kerberos AES-256, LLMNR/NBT-NS/WPAD
poisoning suppression, and SIEM Responder/NTLM-relay alerting.
Aligned with CISA AD Hardening, DISA STIG Windows Network & NIST SP 800-53 SC-8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_AD_PROTO = [
    ("ad_network_segment", "Enterprise internal AD/Windows VLAN or domain network segment", "text"),
    ("enforcement_stack", "Protocol Enforcement Stack (GPO + PAN-OS App-ID + NDR/Responder Detection)", "text"),
    ("smbv1_disabled_smbv3_signed", "SMBv1 disabled fleet-wide and SMBv3 signing/encryption required on all servers", "bool"),
    ("ldaps_channel_binding_enforced", "Cleartext LDAP (TCP/389) simple binds blocked; LDAPS/signing + channel-binding enforced", "bool"),
    ("ntlmv1_blocked_kerberos_aes", "NTLMv1 disabled and NTLMv2 restricted in favor of Kerberos AES-256 auth", "bool"),
    ("llmnr_nbtns_wpad_disabled", "LLMNR, NBT-NS and rogue WPAD multicast name-poisoning protocols disabled across VLANs", "bool"),
    ("ntlm_relay_responder_siem", "NTLM relay attempts, SMB signing downgrades and LLMNR/NBT-NS poisoning alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified internal AD/SMB/LDAPS/NTLM network protocol findings", "text"),
]

_DEMO_AD_PROTO = [
    {
        "ad_network_segment": "prod-ad-tier0-tier1-hardened-vlans",
        "enforcement_stack": "Kerberos AES-256 + SMBv3 Signed + LDAPS Channel-Binding + No LLMNR/NBT-NS",
        "smbv1_disabled_smbv3_signed": True,
        "ldaps_channel_binding_enforced": True,
        "ntlmv1_blocked_kerberos_aes": True,
        "llmnr_nbtns_wpad_disabled": True,
        "ntlm_relay_responder_siem": True,
    },
    {
        "ad_network_segment": "legacy-corp-lan-unsigned-smb-llmnr",
        "enforcement_stack": "Legacy AD LAN (Unsigned SMB / Cleartext LDAP 389 / Open LLMNR & NTLMv1)",
        "smbv1_disabled_smbv3_signed": False,
        "ldaps_channel_binding_enforced": False,
        "ntlmv1_blocked_kerberos_aes": False,
        "llmnr_nbtns_wpad_disabled": False,
        "ntlm_relay_responder_siem": False,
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


def audit_ad_smb_ldaps_ntlm_protocols(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_AD_PROTO
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("smbv1_disabled_smbv3_signed", False):
            risk += 30
            notes.append("Unsigned SMB or legacy SMBv1 allows trivial NTLM relay & wormable exploitation")
        if not item.get("ldaps_channel_binding_enforced", False):
            risk += 25
            notes.append("Cleartext LDAP (389) or missing channel-binding permits AD credential sniffing & relay")
        if not item.get("ntlmv1_blocked_kerberos_aes", False):
            risk += 20
            notes.append("NTLMv1 enabled allows instant offline cracking of domain hashes")
        if not item.get("llmnr_nbtns_wpad_disabled", False):
            risk += 15
            notes.append("Open LLMNR/NBT-NS/WPAD permits Responder hash capture on any corporate subnet")
        if not item.get("ntlm_relay_responder_siem", False):
            risk += 10
            notes.append("NTLM relay and multicast name-poisoning detections not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ad_network_segment": str(item.get("ad_network_segment", "unknown")),
            "enforcement_stack": str(item.get("enforcement_stack", "unknown")),
            "smbv1_disabled_smbv3_signed": bool(item.get("smbv1_disabled_smbv3_signed", False)),
            "ldaps_channel_binding_enforced": bool(item.get("ldaps_channel_binding_enforced", False)),
            "ntlmv1_blocked_kerberos_aes": bool(item.get("ntlmv1_blocked_kerberos_aes", False)),
            "llmnr_nbtns_wpad_disabled": bool(item.get("llmnr_nbtns_wpad_disabled", False)),
            "ntlm_relay_responder_siem": bool(item.get("ntlm_relay_responder_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ad_ldaps_smb_signing_ntlmv1_network_protocol_auditor",
        "standards": ["CISA AD Hardening", "DISA STIG Windows Network", "NIST SP 800-53 SC-8"],
        "total_segments": len(results),
        "critical_segments": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Internal Network SMB Signing, LDAPS & NTLMv1/LLMNR Protocol Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **AD Segments Audited:** {report['total_segments']} ({report['critical_segments']} critical)",
        "",
        "| AD Segment | Stack | SMBv3 Sign | LDAPS+CB | No NTLMv1 | No LLMNR | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ad_network_segment']} | {r['enforcement_stack']} | "
            f"{'Yes' if r['smbv1_disabled_smbv3_signed'] else 'No'} | "
            f"{'Yes' if r['ldaps_channel_binding_enforced'] else 'No'} | "
            f"{'Yes' if r['ntlmv1_blocked_kerberos_aes'] else 'No'} | "
            f"{'Yes' if r['llmnr_nbtns_wpad_disabled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ad-smb-ldaps-ntlm-protocol-sec/audit")
async def api_audit_ad_proto(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ad_smb_ldaps_ntlm_protocols(body.get("items"))


@router.post("/network/ad-smb-ldaps-ntlm-protocol-sec.md", response_class=PlainTextResponse)
async def md_audit_ad_proto(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ad_smb_ldaps_ntlm_protocols(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
