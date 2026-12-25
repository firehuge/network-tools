"""SNMPv3, gNMI/NETCONF/RESTCONF Streaming Telemetry Security Auditor (NIST CM-7 / DISA STIG).

Audits Cisco IOS-XE/NX-OS, Palo Alto PAN-OS, FortiGate, Juniper Junos, Arista EOS, and F5 BIG-IP:
- Zero SNMPv1/v2c community strings; strict SNMPv3 `authPriv` with SHA-256+ and AES-128/256.
- Encrypted streaming telemetry (`gNMI` TLS, `NETCONF` over SSHv2, `RESTCONF` HTTPS).
- Dedicated management VRF / source-interface binding and pinned NMS collector hosts.
- Strict read-only monitoring RBAC (no SNMP `RW` write communities or write views).
- Authenticated SNMPv3 `priv` traps/informs or TLS-verified telemetry collector exports.
- SNMP/NMS auth-failure and telemetry audit logging to SIEM.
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

COLS_SNMP_TELEMETRY_SECURITY = (
    ("vendor", "Detected or specified network device platform"),
    ("telemetry_sec_score", "NIST CM-7 / DISA STIG SNMPv3 & telemetry security score (0-100)", "int"),
    ("telemetry_sec_grade", "SNMPv3 & telemetry security letter grade (A-F)"),
    ("stig_snmp_ready", "Whether SNMPv3 & telemetry controls meet DISA STIG baseline", "bool"),
    ("checks", "Per-control SNMPv3, gNMI & NETCONF check outcomes", "list"),
    ("recommendations", "Prioritized SNMPv3 & telemetry hardening actions", "list"),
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
    if any(k in low for k in ("snmp-server group", "snmp-server user", "netconf-yang")):
        return "cisco_iosxe_nxos"
    if any(k in low for k in ("set system services netconf", "set snmp v3")):
        return "juniper_junos"
    if any(k in low for k in ("config system snmp", "set security-level auth-priv")):
        return "fortinet_fortios"
    if any(k in low for k in ("pan-os", "snmp-setting", "gnmi")):
        return "paloalto_panos"
    return "generic"


def audit_snmp_telemetry_security(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SNMPv3 authPriv, gNMI/NETCONF/RESTCONF TLS, VRF binding, and RO RBAC."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty SNMP / telemetry network configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    legacy_snmp = bool(
        re.search(
            r"\b(?:snmp-server\s+community|community\s+(?:public|private)|version\s+[12]c?|noauthnopriv|\bdes\b|\bmd5\b)\b",
            low,
        )
    )
    snmpv3_authpriv = (
        bool(
            re.search(
                r"\b(?:v3\s+priv|auth-priv|authpriv|priv\s+aes(?:128|192|256)?|authentication-sha|sha256|sha-256)\b",
                low,
            )
        )
        and not legacy_snmp
    )

    encrypted_telemetry = bool(
        re.search(
            r"\b(?:netconf-yang|netconf\s+ssh|gnmi[^\n]*tls|grpc\s+tls|restconf[^\n]*https|telemetry\s+ietf)\b",
            low,
        )
    )

    mgmt_vrf_pinned = bool(
        re.search(
            r"\b(?:source-interface|use-vrf\s+mgmt|vrf\s+mgmt|routing-instance\s+mgmt|management-vrf)\b",
            low,
        )
    )

    rw_enabled = bool(
        re.search(r"\bsnmp-server\s+community[^\n]*\brw\b|\bwrite-view\b|\bauthorization\s+read-write\b", low)
    )
    ro_rbac = (
        bool(re.search(r"\b(?:read-only|ro-view|view\s+\S+\s+included|read\s+\S+|readonly)\b", low))
        and not rw_enabled
    )

    secure_traps = bool(
        re.search(
            r"\b(?:snmp-server\s+host[^\n]*version\s+3\s+priv|trap[^\n]*auth-priv|inform[^\n]*priv|collector[^\n]*tls)\b",
            low,
        )
    )

    nms_logging = bool(
        re.search(r"\b(?:syslog|siem|logging\s+host|snmp-server\s+enable\s+traps\s+snmp\s+authentication)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "snmpv3_authpriv_no_legacy_v1_v2c",
            "status": "pass" if snmpv3_authpriv else "fail",
            "detail": (
                "SNMPv3 authPriv (SHA-256+/AES) enforced with zero SNMPv1/v2c or MD5/DES"
                if snmpv3_authpriv
                else "Legacy SNMPv1/v2c community, noAuthNoPriv, MD5/DES, or missing SNMPv3 authPriv detected"
            ),
        },
        {
            "check": "encrypted_gnmi_netconf_restconf_telemetry",
            "status": "pass" if encrypted_telemetry else "fail",
            "detail": (
                "Encrypted gNMI (TLS) / NETCONF (SSHv2) / RESTCONF (HTTPS) telemetry configured"
                if encrypted_telemetry
                else "Encrypted gNMI/NETCONF/RESTCONF streaming telemetry not detected"
            ),
        },
        {
            "check": "read_only_monitoring_rbac_no_snmp_rw",
            "status": "pass" if ro_rbac else "fail",
            "detail": (
                "Strict read-only monitoring RBAC enforced (zero SNMP RW write access)"
                if ro_rbac
                else "SNMP RW write access detected or read-only monitoring view missing"
            ),
        },
        {
            "check": "mgmt_vrf_and_source_interface_pinned",
            "status": "pass" if mgmt_vrf_pinned else "warn",
            "detail": (
                "SNMP/telemetry bound to dedicated management VRF and source interface"
                if mgmt_vrf_pinned
                else "Management VRF / source-interface pinning not detected"
            ),
        },
        {
            "check": "authenticated_v3_priv_traps_or_tls_collector",
            "status": "pass" if secure_traps else "warn",
            "detail": (
                "SNMPv3 priv traps/informs or TLS-verified telemetry collector configured"
                if secure_traps
                else "Authenticated SNMPv3 priv traps / TLS collector not detected"
            ),
        },
        {
            "check": "nms_auth_failures_logged_to_siem",
            "status": "pass" if nms_logging else "warn",
            "detail": (
                "SNMP authentication failures and NMS polling events logged to SIEM"
                if nms_logging
                else "SNMP/NMS SIEM audit logging not detected"
            ),
        },
    ]

    weights = {
        "snmpv3_authpriv_no_legacy_v1_v2c": (30, "Remove all SNMPv1/v2c communities and MD5/DES; enforce SNMPv3 `authPriv` with SHA-256+ and AES-128/256 (DISA STIG)."),
        "encrypted_gnmi_netconf_restconf_telemetry": (20, "Migrate bulk polling to encrypted gNMI (TLS 1.2/1.3), NETCONF over SSHv2, or RESTCONF over HTTPS."),
        "read_only_monitoring_rbac_no_snmp_rw": (20, "Remove all SNMP RW/write-view privileges and scope monitoring accounts strictly to read-only views."),
        "mgmt_vrf_and_source_interface_pinned": (10, "Pin SNMP/telemetry polling and traps to the dedicated management VRF and loopback/mgmt source interface."),
        "authenticated_v3_priv_traps_or_tls_collector": (10, "Require SNMPv3 `priv` for all traps/informs and TLS certificate validation for telemetry collectors."),
        "nms_auth_failures_logged_to_siem": (10, "Forward SNMP auth-failure traps and NMS access logs to SIEM."),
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
        "telemetry_sec_score": score,
        "telemetry_sec_grade": _grade(score),
        "stig_snmp_ready": snmpv3_authpriv and ro_rbac and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_snmp_telemetry_security_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SNMPv3, gNMI/NETCONF & Streaming Telemetry Security Audit (NIST CM-7 / DISA STIG)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Telemetry Security Score:** **{res['telemetry_sec_score']} / 100 ({res['telemetry_sec_grade']})**",
        f"- **DISA STIG SNMPv3 Ready:** `{'YES' if res['stig_snmp_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/snmp-telemetry-security/audit")
async def api_network_snmp_telemetry_security_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_snmp_telemetry_security(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/snmp-telemetry-security/audit.md")
async def ui_network_snmp_telemetry_security_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_snmp_telemetry_security(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported SNMPv3/telemetry security audit ({res['vendor']}, {res['telemetry_sec_score']}/100)")
    return Response(
        render_snmp_telemetry_security_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-snmp-telemetry-security-audit.md"'},
    )
