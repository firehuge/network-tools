"""Multi-Vendor Firewall & Router Logging, Syslog & SIEM Telemetry Auditor.

Audits PAN-OS, FortiGate, Junos, pfSense, Cisco IOS-XE, VyOS, and MikroTik configs
against OMB M-21-31 (Federal Event Logging Maturity EL0-EL3) and NIST SP 800-92 / AU-2/AU-8/AU-9:
- Remote SIEM / syslog forwarding configured (no local-only blind spots).
- Encrypted syslog transport (TLS/SSL TCP/6514) vs. plaintext UDP/514.
- NTP / time synchronization (NIST AU-8 forensic timestamp alignment).
- Session/deny rule logging & admin/configuration change auditing.
- Flags legacy plaintext SNMPv1/v2c communities when SNMPv3 is absent.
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

COLS_SIEM_LOGGING = (
    ("vendor", "Detected or specified firewall/router vendor"),
    ("logging_score", "OMB M-21-31 & NIST SP 800-92 logging readiness score (0-100)", "int"),
    ("logging_grade", "Logging readiness letter grade (A-F)"),
    ("omb_m2131_tier", "Estimated OMB M-21-31 Event Logging Maturity Tier (EL0-EL3)"),
    ("siem_ready", "Whether the device meets federal remote SIEM telemetry baseline", "bool"),
    ("checks", "Per-control logging & telemetry check outcomes", "list"),
    ("recommendations", "Prioritized logging & SIEM hardening actions", "list"),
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
    if "log-settings syslog" in low or "deviceconfig system" in low:
        return "panos"
    if "config log syslogd" in low or "config system ntp" in low:
        return "fortigate"
    if "set system syslog" in low:
        return "junos"
    if "<syslog>" in low or "<remoteserver>" in low:
        return "pfsense"
    if "logging host " in low or "ntp server " in low:
        return "iosxe"
    if "set system syslog host" in low:
        return "vyos"
    if "/system logging" in low:
        return "mikrotik"
    return "generic"


def audit_siem_logging(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit firewall/router SIEM logging posture against OMB M-21-31 & NIST AU controls."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall/router configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    remote_syslog = bool(re.search(r"\b(?:log-settings\s+syslog|config\s+log\s+syslogd|syslog\s+host|logging\s+host|<remoteserver>|action=remote|syslog\s+server)\b", low))
    tls_syslog = bool(re.search(r"\b(?:transport\s+ssl|transport\s+tls|enc-algorithm\s+high|mode\s+reliable|port\s+6514|tls-profile|protocol\s+tls)\b", low))
    ntp_sync = bool(re.search(r"\b(?:ntp-servers|config\s+system\s+ntp|set\s+system\s+ntp|ntp\s+server|<timeservers>|/system\s+ntp)\b", low))
    deny_session_log = bool(re.search(r"\b(?:log-end\s+yes|log-setting|set\s+logtraffic\s+all|log-default-deny|log\s+session-close|log\s+input|<logdefaultblock>)\b", low))
    admin_audit = bool(re.search(r"\b(?:log-settings\s+config|log-settings\s+system|archive\s+log\s+config|system\s+syslog.*change-log|set\s+event\s+enable|audit-log)\b", low))
    weak_snmp = bool(re.search(r"\b(?:snmp-server\s+community|community\s+public|community\s+private|version\s+v2c|<rocommunity>)\b", low)) and not bool(re.search(r"\b(?:snmpv3|v3\s+priv|authpriv)\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "remote_siem_forwarding", "status": "pass" if remote_syslog else "fail", "detail": "Remote syslog/SIEM forwarding configured" if remote_syslog else "No remote syslog/SIEM forwarding detected (local-only logs fail OMB M-21-31)"},
        {"check": "encrypted_syslog_transport", "status": "pass" if tls_syslog else "warn", "detail": "Encrypted syslog transport (TLS/SSL 6514) configured" if tls_syslog else "Syslog lacks explicit TLS/SSL transport encryption (plaintext UDP/514 risk)"},
        {"check": "ntp_time_synchronization", "status": "pass" if ntp_sync else "fail", "detail": "NTP time synchronization configured (NIST AU-8)" if ntp_sync else "No NTP server configuration detected (forensic log timestamps will drift)"},
        {"check": "session_and_deny_logging", "status": "pass" if deny_session_log else "warn", "detail": "Session-end / implicit-deny traffic logging enabled" if deny_session_log else "Explicit session-end or default-deny traffic logging not detected"},
        {"check": "admin_config_audit_trail", "status": "pass" if admin_audit else "warn", "detail": "Admin/configuration change audit logging enabled" if admin_audit else "Configuration/admin audit trail forwarding not explicitly detected"},
        {"check": "snmp_v3_telemetry_hygiene", "status": "fail" if weak_snmp else "pass", "detail": "Legacy plaintext SNMPv1/v2c community detected without SNMPv3" if weak_snmp else "No legacy plaintext SNMPv1/v2c exposure detected"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "remote_siem_forwarding": (35, "Configure remote syslog forwarding to your central SIEM (OMB M-21-31 EL1 requirement)."),
        "encrypted_syslog_transport": (15, "Switch syslog transport to TLS/SSL over TCP/6514 (RFC 5425) to protect telemetry in transit."),
        "ntp_time_synchronization": (20, "Configure redundant NTP servers so firewall logs align with SIEM timelines (NIST AU-8)."),
        "session_and_deny_logging": (12, "Enable log-at-session-end and default-deny rule logging across all security policies."),
        "admin_config_audit_trail": (10, "Forward system/configuration change audit logs to SIEM for immutable change tracking (NIST AU-9)."),
        "snmp_v3_telemetry_hygiene": (18, "Disable SNMPv1/v2c community strings and migrate monitoring to SNMPv3 AuthPriv (SHA-256 + AES)."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    if not remote_syslog:
        tier = "EL0"
    elif score >= 90 and tls_syslog and ntp_sync:
        tier = "EL3"
    elif score >= 75 and ntp_sync:
        tier = "EL2"
    else:
        tier = "EL1"

    return {
        "vendor": v_used,
        "logging_score": score,
        "logging_grade": _grade(score),
        "omb_m2131_tier": tier,
        "siem_ready": remote_syslog and ntp_sync and not weak_snmp and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_siem_logging_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# OMB M-21-31 & NIST SP 800-92 Firewall Logging & SIEM Telemetry Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **OMB M-21-31 Tier:** **{res['omb_m2131_tier']}**",
        f"- **Logging Readiness Score:** **{res['logging_score']} / 100 ({res['logging_grade']})** | **SIEM Ready:** `{'YES' if res['siem_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/siem-logging/audit")
async def api_network_siem_logging_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_siem_logging(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/siem-logging/audit.md")
async def ui_network_siem_logging_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_siem_logging(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported OMB M-21-31 SIEM logging audit ({res['vendor']}, {res['omb_m2131_tier']})")
    return Response(
        render_siem_logging_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-siem-logging-audit.md"'},
    )
