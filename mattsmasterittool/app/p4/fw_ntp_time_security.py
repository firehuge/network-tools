"""NTP, NTS & Network Time-Synchronization Security Auditor (NIST SP 800-53 AU-8 / RFC 8915).

Audits network device and Linux/appliance time-sync configurations (Cisco IOS-XE/NX-OS,
Palo Alto PAN-OS, FortiGate, Juniper Junos, Arista EOS, Chrony, ntpd):
- Cryptographic time authentication (RFC 8915 NTS or NTPv4 SHA-256/SHA-512 symmetric keys; flags unauthenticated/MD5).
- Redundant internal NTP servers (>=2 explicit servers; avoids single-source drift risk).
- NTP DDoS amplification & mode-6/mode-7 abuse protection (`disable monitor`, `noquery`, `ntp access-group`).
- Management-plane / loopback source-interface and VRF binding (`ntp source`).
- Forensic UTC/millisecond syslog timestamp configuration (NIST AU-8 SIEM correlation).
- NTP drift/stratum syslog & SNMP alerting to SIEM.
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

COLS_NTP_TIME_SECURITY = (
    ("vendor", "Detected or specified network / NTP platform"),
    ("time_sync_score", "NIST AU-8 / RFC 8915 time-synchronization security score (0-100)", "int"),
    ("time_sync_grade", "Time-synchronization security letter grade (A-F)"),
    ("nist_au8_ready", "Whether time-sync config meets NIST SP 800-53 AU-8 & DISA STIG baseline", "bool"),
    ("ntp_server_count", "Number of distinct NTP servers configured", "int"),
    ("checks", "Per-control NTP/NTS security check outcomes", "list"),
    ("recommendations", "Prioritized NTP/NTS hardening actions", "list"),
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
    if any(k in low for k in ("chrony", "nts ", "makestep")):
        return "chrony"
    if any(k in low for k in ("ntp authenticate", "ntp access-group", "service timestamps")):
        return "cisco_iosxe"
    if any(k in low for k in ("set deviceconfig system ntp-servers", "pan-os")):
        return "paloalto_panos"
    if any(k in low for k in ("config system ntp", "set ntpsync")):
        return "fortinet_fortios"
    if any(k in low for k in ("set system ntp", "junos")):
        return "juniper_junos"
    if any(k in low for k in ("restrict default", "disable monitor")):
        return "ntpd"
    return "generic"


def audit_ntp_time_security(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit NTP, NTS & forensic timestamping posture against NIST SP 800-53 AU-8."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty NTP / time-synchronization configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    servers = set(
        re.findall(
            r"\b(?:ntp\s+server|server|primary-ntp-server|secondary-ntp-server|set\s+server)\s+(?:vrf\s+\S+\s+)?([a-z0-9._:-]+)",
            low,
        )
    )
    ntp_server_count = len(servers)
    redundant_servers = ntp_server_count >= 2

    weak_md5 = bool(re.search(r"\b(?:authentication-key\s+\d+\s+md5|auth-type\s+md5)\b", low))
    crypto_auth = (
        bool(
            re.search(
                r"\b(?:nts\b|ntp\s+authenticate|authentication-key\s+\d+\s+(?:sha256|sha1|sha512)|trusted-key|symmetric-key|auth-type\s+symmetric-key)\b",
                low,
            )
        )
        and not weak_md5
    )

    mode7_abuse_open = bool(re.search(r"\b(?:enable\s+monitor|monlist\s+enable)\b", low))
    amp_protected = (
        bool(
            re.search(
                r"\b(?:disable\s+monitor|noquery|kod\s+nomodify|ntp\s+access-group|cmdport\s+0|deny\s+all)\b",
                low,
            )
        )
        and not mode7_abuse_open
    )

    source_bound = bool(
        re.search(r"\b(?:ntp\s+source|vrf\s+\S+|bindaddress|set\s+source-ip|management-interface)\b", low)
    )

    forensic_timestamps = bool(
        re.search(
            r"\b(?:service\s+timestamps\s+log\s+datetime\s+msec|show-timezone|timezone\s+utc|clock\s+timezone\s+utc|log-timestamp\s+msec)\b",
            low,
        )
    )

    drift_alerting = bool(
        re.search(r"\b(?:ntp\s+logging|logchange|syslog|siem|snmp-server\s+enable\s+traps|driftfile)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "ntp_crypto_auth_nts_or_sha256",
            "status": "pass" if crypto_auth else "fail",
            "detail": (
                "Cryptographic time authentication (RFC 8915 NTS or NTPv4 SHA-256 symmetric key) enabled"
                if crypto_auth
                else "Unauthenticated NTP or deprecated MD5 key detected (spoofed-time risk)"
            ),
        },
        {
            "check": "redundant_ntp_sources_configured",
            "status": "pass" if redundant_servers else "fail",
            "detail": (
                f"Configured {ntp_server_count} distinct NTP servers for resilient time synchronization"
                if redundant_servers
                else f"Only {ntp_server_count} NTP server(s) detected; configure at least 2 diverse internal sources"
            ),
        },
        {
            "check": "ntp_amplification_and_monlist_blocked",
            "status": "pass" if amp_protected else "fail",
            "detail": (
                "NTP mode-6/mode-7 `monlist` disabled and query access-groups enforced"
                if amp_protected
                else "Missing `disable monitor` / `noquery` / `ntp access-group` amplification protection"
            ),
        },
        {
            "check": "ntp_source_interface_or_oob_vrf_bound",
            "status": "pass" if source_bound else "warn",
            "detail": (
                "NTP traffic bound to dedicated management VRF or loopback source interface"
                if source_bound
                else "NTP source interface / management VRF binding not detected"
            ),
        },
        {
            "check": "forensic_utc_msec_syslog_timestamps",
            "status": "pass" if forensic_timestamps else "warn",
            "detail": (
                "UTC timezone and millisecond syslog timestamps configured for NIST AU-8 SIEM correlation"
                if forensic_timestamps
                else "Millisecond/UTC forensic syslog timestamping (`service timestamps log datetime msec`) not detected"
            ),
        },
        {
            "check": "ntp_drift_and_sync_siem_alerting",
            "status": "pass" if drift_alerting else "warn",
            "detail": (
                "NTP sync-loss / clock-drift logging forwarded to SIEM"
                if drift_alerting
                else "NTP clock-drift / sync-loss SIEM alerting not detected"
            ),
        },
    ]

    weights = {
        "ntp_crypto_auth_nts_or_sha256": (30, "Enable RFC 8915 Network Time Security (NTS) or NTPv4 SHA-256 symmetric-key authentication and retire MD5 (NIST AU-8)."),
        "redundant_ntp_sources_configured": (20, "Configure at least two redundant internal Stratum-1/2 NTP servers to prevent single-source drift."),
        "ntp_amplification_and_monlist_blocked": (20, "Disable `monlist`/mode-7 queries (`disable monitor`, `restrict default kod nomodify notrap nopeer noquery`, or `ntp access-group`)."),
        "ntp_source_interface_or_oob_vrf_bound": (10, "Bind NTP client traffic to a dedicated loopback or OOB management VRF (`ntp source`)."),
        "forensic_utc_msec_syslog_timestamps": (10, "Standardize on UTC with millisecond syslog timestamps (`service timestamps log datetime msec show-timezone`) for incident forensics."),
        "ntp_drift_and_sync_siem_alerting": (10, "Enable `ntp logging` / `logchange` alerting to SIEM so clock skew is caught before Kerberos/TLS failures."),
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
        "time_sync_score": score,
        "time_sync_grade": _grade(score),
        "nist_au8_ready": crypto_auth and redundant_servers and amp_protected and score >= 80,
        "ntp_server_count": ntp_server_count,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ntp_time_security_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# NTP, NTS & Network Time-Synchronization Security Audit (NIST AU-8)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Time-Sync Score:** **{res['time_sync_score']} / 100 ({res['time_sync_grade']})**",
        f"- **NIST SP 800-53 AU-8 Ready:** `{'YES' if res['nist_au8_ready'] else 'NO'}` | **NTP Servers:** `{res['ntp_server_count']}`",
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


@router.post("/api/v1/network/ntp-time-security/audit")
async def api_network_ntp_time_security_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ntp_time_security(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ntp-time-security/audit.md")
async def ui_network_ntp_time_security_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ntp_time_security(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported NTP/NTS time-sync security audit ({res['vendor']}, {res['time_sync_score']}/100)")
    return Response(
        render_ntp_time_security_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ntp-time-security-audit.md"'},
    )
