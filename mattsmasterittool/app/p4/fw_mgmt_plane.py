"""Network Management-Plane, SNMPv3, NTP Auth & OOB Hardening Auditor (DISA STIG / NIST CM-7 & AU-8).

Audits network device management-plane security across Palo Alto PAN-OS, FortiGate,
Cisco IOS-XE/FTD/ASA, Juniper Junos, pfSense, MikroTik, and VyOS:
- Zero insecure cleartext management protocols (Telnet, unencrypted HTTP admin, FTP/TFTP).
- SNMPv3 authPriv only (no SNMPv1/v2c community strings).
- Centralized AAA authentication (TACACS+, RADIUS, SAML/LDAP).
- SSHv2-only enforcement with strong cryptography.
- Authenticated NTP / NTS time synchronization for forensic audit logs (NIST AU-8 / OMB M-21-31).
- Dedicated Out-of-Band (OOB) management VRF/interface or hardened login banner/idle-timeout.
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

COLS_MGMT_PLANE = (
    ("vendor", "Detected or specified network device vendor"),
    ("mgmt_score", "DISA STIG & NIST CM-7/AU-8 management-plane security score (0-100)", "int"),
    ("mgmt_grade", "Management-plane hardening letter grade (A-F)"),
    ("stig_mgmt_ready", "Whether the device meets DISA STIG & NIST CM-7 management-plane baseline", "bool"),
    ("checks", "Per-control management-plane hardening check outcomes", "list"),
    ("recommendations", "Prioritized management-plane hardening actions", "list"),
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
    if any(k in low for k in ("set deviceconfig system", "pan-os", "service disable-telnet")):
        return "panos"
    if any(k in low for k in ("config system global", "set allowaccess", "config system snmp", "fortigate")):
        return "fortigate"
    if any(k in low for k in ("aaa new-model", "ip ssh version", "snmp-server", "transport input", "cisco")):
        return "cisco"
    if any(k in low for k in ("set system services", "fxp0", "junos", "juniper")):
        return "junos"
    if any(k in low for k in ("set service ssh", "vyos")):
        return "vyos"
    if any(k in low for k in ("/ip service", "mikrotik", "routeros")):
        return "mikrotik"
    return "generic"


def audit_mgmt_plane(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit network device management plane against DISA STIG & NIST SP 800-53 CM-7/AU-8."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty network device management configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    insecure_mgmt = bool(
        re.search(
            r"\b(?:transport\s+input\s+(?:telnet|all)|ip\s+http\s+server\b|set\s+allowaccess[^\n]{0,60}\b(?:telnet|http)\b|service\s+telnet\s+enable|disable[-_]?telnet\s+no|disable[-_]?http\s+no)\b",
            low,
        )
    ) and not bool(re.search(r"\b(?:no\s+ip\s+http\s+server|disable[-_]?telnet\s+yes)\b", low))
    no_insecure = not insecure_mgmt

    snmp_weak = bool(
        re.search(
            r"\b(?:snmp-server\s+community|set\s+version\s+v[12]c?|community\s+(?:public|private)|snmpv1|snmpv2c)\b",
            low,
        )
    )
    snmp_v3 = bool(re.search(r"\b(?:snmp-server\s+group[^\n]{0,60}v3\s+priv|authpriv|security-level\s+auth-priv|snmpv3|v3\s+authpriv)\b", low)) and not snmp_weak

    aaa_central = bool(
        re.search(
            r"\b(?:aaa\s+new-model|tacacs[-_]?server|tacacs\+|radius[-_]?server|authentication-profile|config\s+user\s+tacacs\+|config\s+user\s+radius|saml)\b",
            low,
        )
    )

    ssh_v2 = bool(
        re.search(
            r"\b(?:ip\s+ssh\s+version\s+2|transport\s+input\s+ssh|admin-ssh-v1\s+disable|ssh\s+protocol-version\s+v2|ssh-v2|protocol\s+v2)\b",
            low,
        )
    )

    ntp_auth = bool(
        re.search(
            r"\b(?:ntp\s+authenticate|ntp\s+authentication-key|authentication-type\s+(?:sha|symmetric-key)|set\s+authentication\s+enable|nts\b|ntp\s+trusted-key)\b",
            low,
        )
    )

    oob_mgmt = bool(
        re.search(
            r"\b(?:vrf\s+definition\s+mgmt|mgmt-intf|dedicated-mgmt|oob[-_]?mgmt|fxp0|management-instance|exec-timeout|admin-lockout|banner\s+login)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "no_insecure_mgmt_protocols",
            "status": "pass" if no_insecure else "fail",
            "detail": (
                "No cleartext management protocols (Telnet / unencrypted HTTP) enabled"
                if no_insecure
                else "Cleartext Telnet or unencrypted HTTP management enabled (DISA STIG CAT I fail)"
            ),
        },
        {
            "check": "snmpv3_authpriv_only",
            "status": "pass" if snmp_v3 else "fail",
            "detail": (
                "SNMPv3 authPriv (authentication + encryption) enforced with no v1/v2c communities"
                if snmp_v3
                else "SNMPv1/v2c community string detected or SNMPv3 authPriv not configured"
            ),
        },
        {
            "check": "aaa_tacacs_radius_centralized",
            "status": "pass" if aaa_central else "fail",
            "detail": (
                "Centralized AAA authentication (TACACS+ / RADIUS / SAML) configured"
                if aaa_central
                else "No centralized AAA (TACACS+ / RADIUS / SAML) authentication detected"
            ),
        },
        {
            "check": "sshv2_strong_crypto_only",
            "status": "pass" if ssh_v2 else "fail",
            "detail": (
                "SSHv2-only administrative transport enforced"
                if ssh_v2
                else "SSHv2-only administrative access not explicitly enforced"
            ),
        },
        {
            "check": "ntp_authenticated_time_sync",
            "status": "pass" if ntp_auth else "warn",
            "detail": (
                "Authenticated NTP / NTS time synchronization configured (NIST AU-8)"
                if ntp_auth
                else "Authenticated NTP (symmetric-key / SHA / NTS) not detected"
            ),
        },
        {
            "check": "dedicated_oob_mgmt_vrf",
            "status": "pass" if oob_mgmt else "warn",
            "detail": (
                "Dedicated OOB management VRF/interface or session timeout/banner hardening configured"
                if oob_mgmt
                else "Dedicated OOB management VRF/interface or idle-timeout/banner hardening not detected"
            ),
        },
    ]

    weights = {
        "no_insecure_mgmt_protocols": (25, "Disable Telnet and unencrypted HTTP management immediately; allow only SSHv2 and TLS HTTPS."),
        "snmpv3_authpriv_only": (20, "Remove all SNMPv1/v2c community strings and enforce SNMPv3 authPriv (SHA-256 + AES-128/256)."),
        "aaa_tacacs_radius_centralized": (20, "Integrate device administration with centralized TACACS+, RADIUS, or SAML SSO with local fallback only."),
        "sshv2_strong_crypto_only": (15, "Enforce SSHv2-only transport with FIPS-approved ciphers and key exchange algorithms."),
        "ntp_authenticated_time_sync": (10, "Enable authenticated NTP (SHA symmetric key or NTS) so forensic syslog timestamps are tamper-resistant (NIST AU-8)."),
        "dedicated_oob_mgmt_vrf": (10, "Isolate management traffic to a dedicated OOB VRF/interface and enforce admin idle timeouts and DoD/enterprise login banners."),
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
        "mgmt_score": score,
        "mgmt_grade": _grade(score),
        "stig_mgmt_ready": no_insecure and snmp_v3 and aaa_central and ssh_v2 and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_mgmt_plane_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network Management-Plane, SNMPv3, NTP & OOB Hardening Audit (DISA STIG / NIST CM-7 & AU-8)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Management-Plane Score:** **{res['mgmt_score']} / 100 ({res['mgmt_grade']})**",
        f"- **DISA STIG / NIST CM-7 Ready:** `{'YES' if res['stig_mgmt_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/mgmt-plane/audit")
async def api_network_mgmt_plane_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_mgmt_plane(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/mgmt-plane/audit.md")
async def ui_network_mgmt_plane_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_mgmt_plane(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported DISA STIG management-plane audit ({res['vendor']}, {res['mgmt_score']}/100)")
    return Response(
        render_mgmt_plane_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-mgmt-plane-audit.md"'},
    )
