"""Network AAA, TACACS+, RADIUS/RadSec & 802.1X Policy Server Auditor (NIST IA-2/AC-2 / DISA STIG).

Audits network-device AAA and NAC policy-server configurations across Cisco IOS-XE/ISE,
Aruba ClearPass, Palo Alto PAN-OS, FortiGate/FortiAuthenticator, Juniper Junos, and FreeRADIUS:
- Centralized TACACS+ or RADIUS authentication with local fallback only (no local-only auth).
- Encrypted AAA transport (RadSec TLS 2083, TACACS+ TLS, or strong non-default shared secret; flags weak defaults).
- Command authorization & RBAC privilege separation (aaa authorization commands / read-only vs admin roles).
- Command & session accounting forwarded to centralized AAA/SIEM for non-repudiation.
- Modern EAP-TLS certificate-based 802.1X authentication (flagging PEAP-MSCHAPv2-only / weak EAP).
- Redundant AAA server group (primary + secondary) with deadtime/timeout and brute-force lockout protection.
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

COLS_AAA_RADIUS_TACACS = (
    ("vendor", "Detected or specified AAA / NAC vendor"),
    ("aaa_score", "NIST IA-2/AC-2 & DISA STIG network AAA/NAC score (0-100)", "int"),
    ("aaa_grade", "Network AAA readiness letter grade (A-F)"),
    ("stig_aaa_ready", "Whether AAA/NAC config meets DISA STIG & NIST IA-2/AC-2 baseline", "bool"),
    ("checks", "Per-control AAA / RADIUS / TACACS+ check outcomes", "list"),
    ("recommendations", "Prioritized AAA and NAC hardening actions", "list"),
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
    if any(k in low for k in ("aaa new-model", "tacacs server", "cisco ise", "radius server")):
        return "cisco"
    if any(k in low for k in ("clearpass", "aruba")):
        return "aruba_clearpass"
    if any(k in low for k in ("authentication-profile", "tacplus", "pan-os")):
        return "panos"
    if any(k in low for k in ("config user tacacs+", "config user radius", "fortiauthenticator")):
        return "fortigate"
    if any(k in low for k in ("tacplus-server", "authentication-order", "junos")):
        return "junos"
    if any(k in low for k in ("freeradius", "radsec", "eap-tls")):
        return "freeradius"
    return "generic"


def audit_aaa_radius_tacacs(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit network AAA, TACACS+, RADIUS/RadSec & 802.1X config against NIST IA-2/AC-2 & DISA STIG."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty AAA / TACACS+ / RADIUS / 802.1X configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    no_aaa = bool(re.search(r"\b(?:no\s+aaa\s+new-model|authentication\s+none|login\s+local\s+only)\b", low))
    central_aaa = (
        bool(
            re.search(
                r"\b(?:aaa\s+new-model|tacacs\+?|tacplus|radius\s+server|config\s+user\s+(?:tacacs\+|radius)|authentication-order\s+\[?\s*(?:tacplus|radius)|cisco\s+ise|clearpass)\b",
                low,
            )
        )
        and not no_aaa
    )

    weak_secret = bool(
        re.search(r"\b(?:key\s+(?:0\s+)?(?:testing123|cisco|secret|password|123456|radius123)|secret\s*=\s*(?:testing123|cisco|secret))\b", low)
    )
    encrypted_transport = (
        bool(
            re.search(
                r"\b(?:radsec|tls\s+port\s+2083|tacacs\+?\s+tls|single-connection|key\s+[67]\s+\S+|aes-256|tls-profile|dtls)\b",
                low,
            )
        )
        and not weak_secret
    )

    cmd_authz = bool(
        re.search(
            r"\b(?:aaa\s+authorization\s+(?:commands|exec)|command[-_ ]?authorization|rbac|privilege\s+level|admin-role|tacacs-profile)\b",
            low,
        )
    )

    cmd_acct = bool(
        re.search(
            r"\b(?:aaa\s+accounting\s+(?:commands|exec|system)|accounting\s+start-stop|accounting-server|syslog|siem)\b",
            low,
        )
    )

    weak_eap_only = bool(re.search(r"\b(?:mschapv2|eap-md5|pap\s+only)\b", low)) and not bool(
        re.search(r"\b(?:eap-tls|peap-tls|client-cert|certificate-profile|mfa)\b", low)
    )
    strong_eap = (
        bool(re.search(r"\b(?:eap-tls|peap-tls|client-cert|certificate-profile|dot1x\s+system-auth-control|mfa)\b", low))
        and not weak_eap_only
    )

    # Redundancy: at least 2 server/address lines or explicit primary+secondary / deadtime
    server_hits = len(re.findall(r"\b(?:address\s+ipv4|server\s+\d+\.\d+\.\d+\.\d+|primary-server|secondary-server|server-2|backup-server)\b", low))
    redundant_aaa = server_hits >= 2 or bool(re.search(r"\b(?:deadtime|failover|secondary[-_ ]?server|backup[-_ ]?aaa|login\s+block-for)\b", low))

    checks: list[dict[str, Any]] = [
        {
            "check": "centralized_aaa_with_fallback",
            "status": "pass" if central_aaa else "fail",
            "detail": (
                "Centralized TACACS+/RADIUS AAA configured (not relying on local-only authentication)"
                if central_aaa
                else "Centralized TACACS+/RADIUS AAA missing or explicitly disabled"
            ),
        },
        {
            "check": "encrypted_aaa_transport_and_strong_secret",
            "status": "pass" if encrypted_transport else "fail",
            "detail": (
                "Encrypted AAA transport (RadSec/TACACS+ TLS) or type-6/7 protected strong secret configured"
                if encrypted_transport
                else "Weak/default AAA shared secret detected or RadSec/TLS/protected secret missing"
            ),
        },
        {
            "check": "command_authorization_and_rbac",
            "status": "pass" if cmd_authz else "fail",
            "detail": (
                "Per-command authorization and RBAC role separation configured"
                if cmd_authz
                else "Per-command authorization / RBAC role enforcement not detected"
            ),
        },
        {
            "check": "aaa_command_accounting_to_siem",
            "status": "pass" if cmd_acct else "warn",
            "detail": (
                "AAA command/session accounting enabled for non-repudiation audit trail"
                if cmd_acct
                else "AAA command/exec accounting not detected"
            ),
        },
        {
            "check": "eap_tls_certificate_8021x",
            "status": "pass" if strong_eap else "warn",
            "detail": (
                "Certificate-based EAP-TLS / MFA authentication configured for 802.1X/NAC"
                if strong_eap
                else "Certificate-based EAP-TLS/MFA not detected (or legacy MSCHAPv2/MD5-only in use)"
            ),
        },
        {
            "check": "redundant_aaa_servers_and_lockout",
            "status": "pass" if redundant_aaa else "warn",
            "detail": (
                "Redundant AAA server group (primary + secondary) or deadtime/lockout protection configured"
                if redundant_aaa
                else "Single AAA server or missing deadtime/failover/brute-force lockout protection"
            ),
        },
    ]

    weights = {
        "centralized_aaa_with_fallback": (25, "Enable centralized TACACS+/RADIUS authentication with local emergency fallback only (NIST IA-2 / DISA STIG)."),
        "encrypted_aaa_transport_and_strong_secret": (20, "Deploy RadSec (TLS/2083) or TACACS+ TLS and replace any default/plaintext shared secrets with type-6/AES-encrypted keys."),
        "command_authorization_and_rbac": (20, "Enable per-command authorization and least-privilege RBAC profiles (separate read-only operators from admins)."),
        "aaa_command_accounting_to_siem": (15, "Enable start-stop command and exec accounting forwarded to centralized AAA/SIEM for forensic non-repudiation."),
        "eap_tls_certificate_8021x": (10, "Migrate 802.1X/NAC policies from MSCHAPv2 to certificate-based EAP-TLS or phishing-resistant MFA."),
        "redundant_aaa_servers_and_lockout": (10, "Configure at least two geo/rack-redundant AAA servers with deadtime tuning and login brute-force lockout."),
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
        "aaa_score": score,
        "aaa_grade": _grade(score),
        "stig_aaa_ready": central_aaa and encrypted_transport and cmd_authz and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_aaa_radius_tacacs_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network AAA, TACACS+, RADIUS/RadSec & 802.1X Audit (NIST IA-2/AC-2 / DISA STIG)",
        "",
        f"- **Vendor:** `{res['vendor']}` | **AAA Score:** **{res['aaa_score']} / 100 ({res['aaa_grade']})**",
        f"- **DISA STIG AAA Ready:** `{'YES' if res['stig_aaa_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/aaa-radius-tacacs/audit")
async def api_network_aaa_radius_tacacs_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_aaa_radius_tacacs(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/aaa-radius-tacacs/audit.md")
async def ui_network_aaa_radius_tacacs_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_aaa_radius_tacacs(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported network AAA/TACACS+/RADIUS audit ({res['vendor']}, {res['aaa_score']}/100)")
    return Response(
        render_aaa_radius_tacacs_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-aaa-radius-tacacs-audit.md"'},
    )
