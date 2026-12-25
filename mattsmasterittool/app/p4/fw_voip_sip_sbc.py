"""VoIP, SIP Trunking & Unified Communications (UC) SBC Firewall Auditor (NIST SP 800-58).

Audits enterprise VoIP, SIP trunking, and Session Border Controller (SBC) security across
Cisco CUBE, Oracle/Acme Packet, AudioCodes, Ribbon SBC, PAN-OS, and FortiGate:
- Encrypted SIP signaling (TLS/SIPS 5061) and media encryption (SRTP/DTLS-SRTP; flags plaintext RTP/UDP-5060).
- Perimeter SIP-ALG disabled when SBC manages signaling/NAT (preventing SDP corruption & bypass).
- Dedicated Voice VLAN & QoS DSCP (EF/CS3) with voice-to-data network segmentation.
- Toll-fraud & SIP INVITE/REGISTER flood rate-limiting + authenticated SIP trunks (mTLS/digest).
- B2BUA topology hiding & internal header stripping on external SIP trunks.
- CDR and SIP security-event forwarding to SIEM for toll-fraud / brute-force alerting.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_VOIP_SIP_SBC = (
    ("vendor", "Detected or specified SBC / VoIP firewall vendor"),
    ("voip_score", "NIST SP 800-58 VoIP / SIP / SBC security score (0-100)", "int"),
    ("voip_grade", "VoIP / SBC security letter grade (A-F)"),
    ("nist_800_58_ready", "Whether VoIP/SBC config meets NIST SP 800-58 baseline", "bool"),
    ("checks", "Per-control VoIP / SIP / SBC check outcomes", "list"),
    ("recommendations", "Prioritized VoIP & SBC hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("voice service voip", "dial-peer voice", "cisco cube", "sip-ua")):
        return "cisco_cube"
    if any(k in low for k in ("session-agent", "sip-interface", "acme-packet", "oracle sbc")):
        return "oracle_sbc"
    if any(k in low for k in ("audiocodes", "ip-group")):
        return "audiocodes"
    if any(k in low for k in ("ribbon", "sonus", "sbc")):
        return "ribbon_sbc"
    if any(k in low for k in ("pan-os", "alg-override", "application-override")):
        return "panos"
    if any(k in low for k in ("config voip profile", "fortigate")):
        return "fortigate"
    return "generic"


def audit_voip_sip_sbc(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit VoIP, SIP trunking & SBC firewall security against NIST SP 800-58."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty VoIP / SIP / SBC firewall configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    plaintext_only = bool(re.search(r"\b(?:rtp-only|no\s+srtp|plaintext\s+sip|udp\s+5060\s+only)\b", low))
    tls_srtp = (
        bool(re.search(r"\b(?:sips|sip-tls|transport\s+tls|port\s+5061)\b", low))
        and bool(re.search(r"\b(?:srtp|dtls-srtp|sdes|media-encryption\s+srtp)\b", low))
        and not plaintext_only
    )

    alg_enabled = bool(re.search(r"(?<!no\s)\b(?:sip-alg\s+enable|set\s+default-voip-alg-mode\s+proxy-based|ip\s+nat\s+service\s+sip\s+udp)\b", low))
    alg_disabled_or_sbc = (
        bool(
            re.search(
                r"\b(?:no\s+ip\s+nat\s+service\s+sip|sip-alg\s+disable|disable-sip-alg|alg-override|no\s+sip\s+alg|b2bua|session-border-controller)\b",
                low,
            )
        )
        and not alg_enabled
    )

    voice_vlan_qos = bool(
        re.search(
            r"\b(?:voice[-_ ]?vlan|dscp\s+(?:ef|46|cs3|24)|qos[-_ ]?voice|voice[-_ ]?zone|voice[-_ ]?segment)\b",
            low,
        )
    )

    toll_fraud_guard = bool(
        re.search(
            r"\b(?:toll[-_ ]?fraud|invite[-_ ]?rate[-_ ]?limit|register[-_ ]?rate|call[-_ ]?rate[-_ ]?limit|cac\b|max-connections|mtls|digest-auth|stir-shaken)\b",
            low,
        )
    )

    topo_hiding = bool(
        re.search(
            r"\b(?:topology[-_ ]?hiding|header[-_ ]?manipulation|strip[-_ ]?user[-_ ]?agent|b2bua|media[-_ ]?anchoring|privacy[-_ ]?header)\b",
            low,
        )
    )

    cdr_siem = bool(
        re.search(r"\b(?:cdr\b|call-detail-record|sip[-_ ]?log|syslog|siem|accounting)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "sip_tls_and_srtp_encryption",
            "status": "pass" if tls_srtp else "fail",
            "detail": (
                "SIP-TLS (5061) signaling and SRTP media encryption enforced on trunks"
                if tls_srtp
                else "Missing SIP-TLS signaling or SRTP media encryption (plaintext VoIP exposure)"
            ),
        },
        {
            "check": "sip_alg_disabled_and_sbc_anchored",
            "status": "pass" if alg_disabled_or_sbc else "fail",
            "detail": (
                "Perimeter SIP-ALG disabled / signaling properly anchored on dedicated SBC/B2BUA"
                if alg_disabled_or_sbc
                else "Perimeter SIP-ALG enabled or dedicated SBC/B2BUA anchoring not detected"
            ),
        },
        {
            "check": "voice_vlan_segmentation_and_qos",
            "status": "pass" if voice_vlan_qos else "warn",
            "detail": (
                "Dedicated Voice VLAN/zone isolation and DSCP EF/CS3 QoS configured"
                if voice_vlan_qos
                else "Dedicated Voice VLAN segmentation or DSCP EF/CS3 QoS not detected"
            ),
        },
        {
            "check": "toll_fraud_and_sip_flood_protection",
            "status": "pass" if toll_fraud_guard else "fail",
            "detail": (
                "Toll-fraud controls, SIP INVITE/REGISTER rate-limiting, or mTLS/STIR-SHAKEN auth configured"
                if toll_fraud_guard
                else "No SIP flood rate-limiting, call-admission control, or toll-fraud protection detected"
            ),
        },
        {
            "check": "b2bua_topology_hiding_enabled",
            "status": "pass" if topo_hiding else "warn",
            "detail": (
                "B2BUA topology hiding / internal SIP header stripping active on external trunks"
                if topo_hiding
                else "B2BUA topology hiding or internal SIP header stripping not detected"
            ),
        },
        {
            "check": "cdr_and_sip_siem_logging",
            "status": "pass" if cdr_siem else "warn",
            "detail": (
                "CDR and SIP security-event forwarding to SIEM enabled"
                if cdr_siem
                else "CDR / SIP security-event logging to SIEM not detected"
            ),
        },
    ]

    weights = {
        "sip_tls_and_srtp_encryption": (25, "Enforce SIP-TLS (TCP/5061) and SRTP/DTLS-SRTP on all internal and external SIP trunks (NIST SP 800-58)."),
        "toll_fraud_and_sip_flood_protection": (20, "Configure SIP INVITE/REGISTER rate-limiting, Call Admission Control (CAC), mTLS trunk auth, and international toll-fraud blocks."),
        "sip_alg_disabled_and_sbc_anchored": (20, "Disable perimeter firewall SIP-ALG and anchor all external VoIP signaling/media on a hardened SBC/B2BUA."),
        "voice_vlan_segmentation_and_qos": (15, "Isolate endpoints on a dedicated Voice VLAN with strict ACLs to data subnets and DSCP EF (46) / CS3 (24) QoS."),
        "b2bua_topology_hiding_enabled": (10, "Enable B2BUA topology hiding to strip internal IP addresses and PBX User-Agent headers from outbound SIP."),
        "cdr_and_sip_siem_logging": (10, "Stream CDRs and failed SIP REGISTER/INVITE alerts to SIEM for real-time toll-fraud detection."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "voip_score": score,
        "voip_grade": _grade(score),
        "nist_800_58_ready": tls_srtp and alg_disabled_or_sbc and toll_fraud_guard and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_voip_sip_sbc_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# VoIP, SIP Trunking & SBC Firewall Security Audit (NIST SP 800-58)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **VoIP/SBC Score:** **{res['voip_score']} / 100 ({res['voip_grade']})**",
        f"- **NIST SP 800-58 Ready:** `{'YES' if res['nist_800_58_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/voip-sip-sbc/audit")
async def api_network_voip_sip_sbc_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_voip_sip_sbc(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/voip-sip-sbc/audit.md")
async def ui_network_voip_sip_sbc_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_voip_sip_sbc(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported VoIP/SIP/SBC security audit ({res['vendor']}, {res['voip_score']}/100)")
    return Response(
        render_voip_sip_sbc_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-voip-sip-sbc-audit.md"'},
    )
