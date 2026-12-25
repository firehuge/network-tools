"""Precision Time Protocol (PTP / IEEE 1588v2) & PNT Timing Security Auditor (NIST SC-45 / IEEE 1588-2019 / CISA PNT).

Audits Meinberg LANTIME, Microchip SyncServer, Cisco Nexus/IOS-XE PTP, and Arista PTP configs:
- IEEE 1588-2019 Prong A AUTHENTICATION TLV (HMAC-SHA256 / AES-GMAC) or MACsec L2 protection on PTP domains.
- BMCA Grandmaster role locking (master-only / slave-only, strict priority1/priority2) blocking rogue GM hijack.
- Multi-constellation GNSS spoofing/jamming detection with rubidium/OCXO holdover and redundant ePRTC backup.
- Dedicated PTP VLAN/domain with hardware Boundary/Transparent Clocks and untrusted port announce-drop.
- OOB management VRF with TLS 1.3/SSHv2 and TACACS+/RBAC for Grandmaster appliances.
- Clock-offset drift, GNSS spoof/jam, BMCA parent-change, and holdover alarms forwarded to SIEM/NMS.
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

COLS_PTP_IEEE1588_TIMING = (
    ("vendor", "Detected or specified PTP / IEEE 1588 timing platform"),
    ("ptp_security_score", "NIST SC-45 / IEEE 1588-2019 / CISA PNT timing security score (0-100)", "int"),
    ("ptp_security_grade", "PTP timing security letter grade (A-F)"),
    ("cisa_pnt_ready", "Whether PTP/PNT deployment meets NIST SC-45 & CISA PNT Resiliency baseline", "bool"),
    ("checks", "Per-control Prong-A auth, BMCA lock, GNSS anti-spoof, VLAN & SIEM check outcomes", "list"),
    ("recommendations", "Prioritized PTP / IEEE 1588 timing hardening actions", "list"),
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
    if any(k in low for k in ("meinberg", "lantime")):
        return "meinberg_lantime"
    if any(k in low for k in ("syncserver", "microchip")):
        return "microchip_syncserver"
    if any(k in low for k in ("nexus", "ios-xe", "cisco ptp")):
        return "cisco_ptp"
    if any(k in low for k in ("arista", "eos ptp")):
        return "arista_ptp"
    return "multi_vendor_ptp"


def audit_ptp_ieee1588_timing(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit PTP / IEEE 1588v2 timing security against NIST SC-45, IEEE 1588-2019 & CISA PNT."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. IEEE 1588-2019 Prong A Authentication TLV or MACsec L2
    has_auth = bool(re.search(r"prong-?a|authentication-tlv|hmac-sha256|aes-gmac|ptp-macsec|ptp-auth", low))
    has_noauth = bool(re.search(r"ptp-auth\s+disable|unauthenticated-ptp", low))
    if has_auth and not has_noauth:
        checks.append({"control": "ptp_prong_a_auth_tlv", "status": "pass", "detail": "IEEE 1588-2019 Prong A AUTHENTICATION TLV (HMAC-SHA256/AES-GMAC) or MACsec enforced"})
    else:
        score -= 25
        checks.append({"control": "ptp_prong_a_auth_tlv", "status": "fail", "detail": "Missing IEEE 1588-2019 Prong A authentication TLV or MACsec L2 protection"})
        recs.append("Enable IEEE 1588-2019 Prong A AUTHENTICATION TLV (HMAC-SHA256/AES-GMAC) or MACsec on all PTP timing links.")

    # 2. BMCA Grandmaster Role Lockdown
    has_bmca = bool(re.search(r"master-only|slave-only|bmca-lock|role-lock|announce-drop", low))
    if has_bmca:
        checks.append({"control": "bmca_grandmaster_lockdown", "status": "pass", "detail": "BMCA port role locking (master-only/slave-only) blocks rogue Grandmaster hijack"})
    else:
        score -= 20
        checks.append({"control": "bmca_grandmaster_lockdown", "status": "fail", "detail": "No BMCA role locking detected; ports vulnerable to rogue Grandmaster spoofing"})
        recs.append("Configure explicit master-only/slave-only BMCA port roles and drop PTP Announce messages on untrusted access ports.")

    # 3. GNSS Anti-Spoofing / Anti-Jamming & Rubidium Holdover
    has_gnss = bool(re.search(r"anti-spoof|gnss-jam-detect|rubidium|ocxo-holdover|eprtc|multi-constellation", low))
    if has_gnss:
        checks.append({"control": "gnss_spoofing_jamming_holdover", "status": "pass", "detail": "GNSS anti-spoofing/jamming detection with rubidium/OCXO holdover and ePRTC backup"})
    else:
        score -= 15
        checks.append({"control": "gnss_spoofing_jamming_holdover", "status": "fail", "detail": "No GNSS spoofing/jamming detection or oscillator holdover resilience detected"})
        recs.append("Enable multi-constellation GNSS spoofing/jamming detection with rubidium/OCXO holdover and terrestrial ePRTC failover.")

    # 4. Dedicated PTP VLAN & Hardware Boundary/Transparent Clocks
    has_vlan = bool(re.search(r"ptp-vlan|boundary-clock|transparent-clock|ptp-domain|hardware-timestamp", low))
    if has_vlan:
        checks.append({"control": "ptp_dedicated_vlan_domain", "status": "pass", "detail": "Dedicated PTP VLAN/domain with hardware Boundary/Transparent Clocks configured"})
    else:
        score -= 15
        checks.append({"control": "ptp_dedicated_vlan_domain", "status": "fail", "detail": "No dedicated PTP VLAN/domain or hardware Boundary/Transparent Clock isolation detected"})
        recs.append("Isolate PTP onto a dedicated VLAN/domain using hardware-timestamped Boundary or Transparent Clocks.")

    # 5. OOB Grandmaster Management & TACACS+/RBAC
    has_oob = bool(re.search(r"oob-vrf|mgmt-vrf|tacacs|ssh-v2|tls-?1\.3|rbac", low))
    if has_oob:
        checks.append({"control": "ptp_mgmt_oob_rbac", "status": "pass", "detail": "PTP Grandmaster management isolated on OOB VRF with TLS 1.3/SSHv2 & RBAC"})
    else:
        score -= 15
        checks.append({"control": "ptp_mgmt_oob_rbac", "status": "fail", "detail": "No OOB management VRF or TACACS+/RBAC protection detected for PTP Grandmasters"})
        recs.append("Restrict PTP Grandmaster and Boundary Clock management to an OOB VRF with TLS 1.3/SSHv2 and TACACS+ RBAC.")

    # 6. Offset Drift, BMCA Change & Holdover SIEM Telemetry
    has_siem = bool(re.search(r"syslog|siem|snmpv3|offset-alarm|holdover-trap|bmca-alert", low))
    if has_siem:
        checks.append({"control": "ptp_offset_holdover_siem", "status": "pass", "detail": "PTP offset-drift, GNSS spoof, BMCA change, and holdover alarms sent to SIEM"})
    else:
        score -= 10
        checks.append({"control": "ptp_offset_holdover_siem", "status": "fail", "detail": "No SIEM/SNMPv3 telemetry detected for PTP offset-drift or holdover alarms"})
        recs.append("Stream PTP clock-offset anomalies, BMCA Grandmaster changes, and GNSS spoof/holdover alarms to central SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "ptp_security_score": score,
        "ptp_security_grade": _grade(score),
        "cisa_pnt_ready": score >= 80 and not has_noauth,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ptp_ieee1588_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Precision Time Protocol (PTP / IEEE 1588v2) & PNT Timing Security Audit (NIST SC-45 / CISA PNT)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **PTP Timing Security Score:** **{res['ptp_security_score']} / 100 ({res['ptp_security_grade']})**",
        f"- **CISA PNT / NIST SC-45 Ready:** `{'YES' if res['cisa_pnt_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/ptp-ieee1588-timing/audit")
async def api_ptp_ieee1588_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ptp_ieee1588_timing(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ptp-ieee1588-timing/audit.md")
async def ui_ptp_ieee1588_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ptp_ieee1588_timing(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported PTP / IEEE 1588 Timing Security Audit ({res['ptp_security_score']}/100)")
    return Response(
        render_ptp_ieee1588_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ptp-ieee1588-timing-audit.md"'},
    )
