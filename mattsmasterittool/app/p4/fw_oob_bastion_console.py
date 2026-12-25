"""OOB Console Server, BMC/IPMI & Jump-Host Bastion Network Security Auditor (NIST AC-17 / STIG).

Audits Out-of-Band (OOB) console servers (Opengear, Avocent, Cisco Terminal Server),
BMC/iDRAC/iLO/IPMI management-VLAN firewalls, and SSH jump-host/bastion configs:
- Dedicated OOB management VRF / isolated VLAN (flags internet or production-plane exposure).
- Encrypted remote-management protocols (SSHv2, HTTPS/TLS, IPMI cipher-suite 17; flags Telnet, HTTP, IPMI cipher-0).
- Centralized MFA / SSO / TACACS+ bastion authentication (NIST IA-2(1)).
- Session recording / keystroke & command audit forwarding to SIEM (NIST AU-2/AU-3).
- Strict bastion source-IP allowlisting and idle session timeouts (`exec-timeout`, `ClientAliveInterval`).
- Cellular / secondary OOB failover readiness for network-outage disaster recovery.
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

COLS_OOB_BASTION_CONSOLE = (
    ("vendor", "Detected or specified OOB console / bastion platform"),
    ("oob_security_score", "NIST AC-17 / DISA STIG OOB & bastion security score (0-100)", "int"),
    ("oob_security_grade", "OOB & bastion security letter grade (A-F)"),
    ("nist_ac17_oob_ready", "Whether OOB console & bastion network meets NIST AC-17 / STIG baseline", "bool"),
    ("checks", "Per-control OOB & bastion security check outcomes", "list"),
    ("recommendations", "Prioritized OOB console, BMC & bastion hardening actions", "list"),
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
    if any(k in low for k in ("opengear", "ogcli", "lighthouse")):
        return "opengear"
    if any(k in low for k in ("idrac", "ilo", "ipmi", "redfish")):
        return "bmc_idrac_ilo"
    if any(k in low for k in ("teleport", "boundary", "bastion", "sshd_config")):
        return "ssh_bastion"
    if any(k in low for k in ("line tty", "transport input", "vrf definition")):
        return "cisco_terminal_server"
    return "generic"


def audit_oob_bastion_console(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit OOB console server, BMC/IPMI VLAN, and SSH bastion network security."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty OOB console / BMC / bastion configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    exposed_oob = bool(
        re.search(r"\b(?:from\s+untrust\s+to\s+(?:oob|bmc|idrac|ilo|ipmi)|permit\s+ip\s+any\s+.*(?:ipmi|idrac|ilo|oob)|public-ip-bmc)\b", low)
    )
    oob_isolated = (
        bool(
            re.search(
                r"\b(?:vrf\s+(?:definition\s+)?(?:oob|mgmt)|oob-vlan|bmc-vlan|management-vrf|air-gapped-oob|deny\s+ip\s+any\s+oob|zone\s+oob-mgmt)\b",
                low,
            )
        )
        and not exposed_oob
    )

    insecure_proto = bool(
        re.search(r"\b(?:transport\s+input\s+(?:all|telnet)|cipher-suite\s+0|ipmi-cipher-0|telnet\s+enable|http\s+enable|vnc-unencrypted)\b", low)
    )
    encrypted_proto = (
        bool(
            re.search(
                r"\b(?:transport\s+input\s+ssh|ssh\s+version\s+2|protocol\s+2|tls\s*1\.[23]|https-only|redfish-https|cipher-suite\s+17)\b",
                low,
            )
        )
        and not insecure_proto
    )

    mfa_central_auth = bool(
        re.search(
            r"\b(?:mfa|fido2|webauthn|pam_duo|okta|sso|oidc|tacacs|radius|authenticationmethods\s+publickey,keyboard-interactive)\b",
            low,
        )
    )

    session_recording = bool(
        re.search(
            r"\b(?:session-recording|audit-log|keystroke-log|syslog|siem|tlog|tty-audit|portlog)\b",
            low,
        )
    )

    allowlist_timeout = bool(
        re.search(
            r"\b(?:exec-timeout|clientaliveinterval|idle-timeout|access-class|allow-list|bastion-only|jump-host-only)\b",
            low,
        )
    )

    cellular_failover = bool(
        re.search(
            r"\b(?:cellular-failover|lte-failover|4g|5g|secondary-oob|modem-failover|dual-uplink-oob)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "oob_vrf_and_bmc_vlan_isolation",
            "status": "pass" if oob_isolated else "fail",
            "detail": (
                "OOB console and BMC/IPMI interfaces isolated in dedicated management VRF/VLAN with no public exposure"
                if oob_isolated
                else "OOB/BMC isolation missing or exposed to untrusted/production networks"
            ),
        },
        {
            "check": "encrypted_oob_protocols_no_telnet_cipher0",
            "status": "pass" if encrypted_proto else "fail",
            "detail": (
                "Encrypted SSHv2 / HTTPS-TLS / IPMI cipher-suite 17 enforced (no Telnet or IPMI cipher-0)"
                if encrypted_proto
                else "Cleartext Telnet/HTTP or IPMI cipher-0 detected, or encrypted management protocol missing"
            ),
        },
        {
            "check": "bastion_mfa_and_central_aaa_enforced",
            "status": "pass" if mfa_central_auth else "fail",
            "detail": (
                "Centralized MFA/FIDO2/SSO or TACACS+ authentication enforced on bastion/OOB entry"
                if mfa_central_auth
                else "Missing centralized MFA/SSO/TACACS+ authentication on OOB/bastion access"
            ),
        },
        {
            "check": "session_recording_and_siem_forwarding",
            "status": "pass" if session_recording else "warn",
            "detail": (
                "Console/bastion session recording and audit logs forwarded to SIEM"
                if session_recording
                else "Session recording / keystroke logging to SIEM not detected"
            ),
        },
        {
            "check": "source_allowlist_and_idle_timeout",
            "status": "pass" if allowlist_timeout else "warn",
            "detail": (
                "Bastion source allowlist and idle session timeout configured"
                if allowlist_timeout
                else "Bastion source-IP allowlist or idle session timeout not detected"
            ),
        },
        {
            "check": "cellular_or_secondary_oob_failover",
            "status": "pass" if cellular_failover else "warn",
            "detail": (
                "Cellular LTE/5G or secondary OOB failover path configured for network-down DR"
                if cellular_failover
                else "No cellular or secondary OOB failover path detected"
            ),
        },
    ]

    weights = {
        "oob_vrf_and_bmc_vlan_isolation": (25, "Isolate all console servers and iDRAC/iLO/IPMI BMCs in a dedicated OOB VRF/VLAN unreachable from production or internet."),
        "encrypted_oob_protocols_no_telnet_cipher0": (25, "Disable Telnet, cleartext HTTP, and IPMI cipher-suite 0; enforce SSHv2, TLS 1.2+/1.3, and Redfish HTTPS."),
        "bastion_mfa_and_central_aaa_enforced": (20, "Require hardware MFA/FIDO2 or centralized SSO/TACACS+ on every OOB console and jump-host login (NIST IA-2(1))."),
        "session_recording_and_siem_forwarding": (15, "Enable full TTY/SSH session recording and forward console/bastion logs to SIEM (NIST AU-2/AU-3)."),
        "source_allowlist_and_idle_timeout": (10, "Enforce bastion-only source allowlists and <=10-minute idle timeouts (`exec-timeout` / `ClientAliveInterval`)."),
        "cellular_or_secondary_oob_failover": (5, "Provision cellular LTE/5G or independent secondary OOB failover for primary-WAN outage recovery."),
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
        "oob_security_score": score,
        "oob_security_grade": _grade(score),
        "nist_ac17_oob_ready": oob_isolated and encrypted_proto and mfa_central_auth and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_oob_bastion_console_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# OOB Console Server, BMC/IPMI & Bastion Network Security Audit (NIST AC-17)",
        "",
        f"- **Platform:** `{res['vendor']}` | **OOB Security Score:** **{res['oob_security_score']} / 100 ({res['oob_security_grade']})**",
        f"- **NIST AC-17 / STIG Ready:** `{'YES' if res['nist_ac17_oob_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/oob-bastion-console/audit")
async def api_network_oob_bastion_console_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_oob_bastion_console(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/oob-bastion-console/audit.md")
async def ui_network_oob_bastion_console_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_oob_bastion_console(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported OOB console & bastion security audit ({res['vendor']}, {res['oob_security_score']}/100)")
    return Response(
        render_oob_bastion_console_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-oob-bastion-console-audit.md"'},
    )
