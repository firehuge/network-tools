"""SSL-VPN & Remote-Access Edge Appliance Hardening Auditor (CISA ED 24-01 / NIST SP 800-113).

Audits Palo Alto GlobalProtect, FortiGate SSL-VPN, Cisco AnyConnect/FTD, Ivanti, and F5 APM:
- Phishing-resistant MFA (SAML/OIDC IdP, FIDO2, or client-certificate) — no single-factor local VPN.
- Modern TLS 1.2/1.3 & AEAD ciphers only (zero TLS 1.0/1.1, SSLv3, RC4, or 3DES).
- Full-tunnel enforcement (or explicit least-privilege VPN group ACLs; zero `permit any any` VPN).
- Endpoint HIP / EDR device-posture check required before granting internal tunnel access.
- Admin management portal decoupled from public SSL-VPN listener (CISA ED 24-01 / edge CVE defense).
- VPN auth-failure, brute-force lockout, and session syslog streaming to SIEM.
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

COLS_SSL_VPN_EDGE = (
    ("vendor", "Detected or specified SSL-VPN / remote-access gateway platform"),
    ("ssl_vpn_score", "CISA ED 24-01 / NIST SP 800-113 SSL-VPN security score (0-100)", "int"),
    ("ssl_vpn_grade", "SSL-VPN edge security letter grade (A-F)"),
    ("cisa_ed_2401_ready", "Whether SSL-VPN edge meets CISA ED 24-01 & NIST SP 800-113 baseline", "bool"),
    ("checks", "Per-control MFA, TLS, HIP posture & management-isolation check outcomes", "list"),
    ("recommendations", "Prioritized SSL-VPN edge-appliance hardening actions", "list"),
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
    if any(k in low for k in ("globalprotect", "hip-profile", "pan-os")):
        return "paloalto_globalprotect"
    if any(k in low for k in ("config vpn ssl", "sslvpn", "fortigate")):
        return "fortinet_sslvpn"
    if any(k in low for k in ("anyconnect", "webvpn", "tunnel-group")):
        return "cisco_anyconnect"
    if any(k in low for k in ("ivanti", "pulse-secure", "f5 apm", "access-policy")):
        return "enterprise_sslvpn"
    return "generic"


def audit_ssl_vpn_edge(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SSL-VPN MFA, TLS 1.2/1.3, least-privilege tunnel ACLs, HIP/EDR, and mgmt isolation."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty SSL-VPN / remote-access gateway configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    weak_auth = bool(re.search(r"\bno\s+mfa\b|\blocal-auth-only\b|\bdisable-mfa\b", low))
    mfa_enforced = (
        bool(
            re.search(
                r"\b(?:saml|oidc|fido2|webauthn|client-certificate|certificate-profile|mfa|duo|okta|two-factor)\b",
                low,
            )
        )
        and not weak_auth
    )

    weak_tls = bool(re.search(r"\b(?:tlsv1\.0|tlsv1\.1|sslv3|rc4|3des|des-cbc)\b", low))
    modern_tls = (
        bool(re.search(r"\b(?:tlsv1\.3|tlsv1\.2|tls1-2|tls1-3|min-tls-ver\s+1\.[23]|aes-?256-?gcm)\b", low))
        and not weak_tls
    )

    broad_vpn = bool(re.search(r"\bsplit-tunnel\s+all\b|\bpermit\s+ip\s+any\s+any\b", low))
    tunnel_acl = (
        bool(
            re.search(
                r"\b(?:full-tunnel|no-split-tunnel|split-tunnel\s+disable|vpn-acl|group-policy|least-privilege)\b",
                low,
            )
        )
        and not broad_vpn
    )

    hip_posture = bool(
        re.search(r"\b(?:hip-profile|host-check|posture-check|edr-check|device-certificate|csd)\b", low)
    )

    mgmt_exposed = bool(re.search(r"\badmin-on-vpn-interface\b|\bexternal-mgmt\s+enable\b", low))
    mgmt_decoupled = (
        bool(re.search(r"\b(?:mgmt-interface-isolated|disable-external-admin|oob-mgmt|dedicated-mgmt)\b", low))
        and not mgmt_exposed
    )

    vpn_logging = bool(
        re.search(r"\b(?:syslog|siem|logging\s+host|login-lockout|brute-force-lockout|auth-log)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "phishing_resistant_mfa_or_client_cert",
            "status": "pass" if mfa_enforced else "fail",
            "detail": (
                "Phishing-resistant MFA (SAML/OIDC/FIDO2/client-cert) enforced on SSL-VPN"
                if mfa_enforced
                else "MFA missing or single-factor local VPN authentication detected"
            ),
        },
        {
            "check": "modern_tls_12_13_no_legacy_ciphers",
            "status": "pass" if modern_tls else "fail",
            "detail": (
                "TLS 1.2/1.3 with strong AEAD ciphers enforced (zero TLS 1.0/1.1, RC4, or 3DES)"
                if modern_tls
                else "Legacy TLS 1.0/1.1, SSLv3, RC4, 3DES, or missing TLS 1.2/1.3 floor detected"
            ),
        },
        {
            "check": "full_tunnel_and_least_privilege_vpn_acl",
            "status": "pass" if tunnel_acl else "fail",
            "detail": (
                "Full-tunnel / least-privilege per-group VPN ACLs enforced"
                if tunnel_acl
                else "Broad `permit any any` VPN access or uncontrolled split-tunneling detected"
            ),
        },
        {
            "check": "endpoint_hip_edr_posture_check",
            "status": "pass" if hip_posture else "warn",
            "detail": (
                "Endpoint HIP / EDR device-posture verification required before tunnel grant"
                if hip_posture
                else "Endpoint HIP / EDR posture check not detected"
            ),
        },
        {
            "check": "admin_mgmt_decoupled_from_public_vpn",
            "status": "pass" if mgmt_decoupled else "warn",
            "detail": (
                "Admin management interface decoupled from external SSL-VPN listener (CISA ED 24-01)"
                if mgmt_decoupled
                else "Admin management separation from external SSL-VPN portal not verified"
            ),
        },
        {
            "check": "vpn_auth_lockout_and_siem_logging",
            "status": "pass" if vpn_logging else "warn",
            "detail": (
                "VPN brute-force lockout and auth/session events streamed to SIEM"
                if vpn_logging
                else "VPN auth-lockout / SIEM log streaming not detected"
            ),
        },
    ]

    weights = {
        "phishing_resistant_mfa_or_client_cert": (30, "Require phishing-resistant MFA (SAML/OIDC FIDO2 or machine/user client certificates) on all SSL-VPN portals (CISA ED 24-01)."),
        "modern_tls_12_13_no_legacy_ciphers": (20, "Enforce TLS 1.2/1.3 AEAD ciphers only; disable TLS 1.0/1.1, SSLv3, RC4, and 3DES (NIST SP 800-113)."),
        "full_tunnel_and_least_privilege_vpn_acl": (20, "Enforce full-tunnel routing and least-privilege per-group VPN ACLs; eliminate `permit ip any any` VPN pools."),
        "endpoint_hip_edr_posture_check": (10, "Require endpoint HIP/EDR health and managed device-certificate checks before granting internal access."),
        "admin_mgmt_decoupled_from_public_vpn": (10, "Disable admin GUI/SSH on the public SSL-VPN interface and restrict management strictly to OOB."),
        "vpn_auth_lockout_and_siem_logging": (10, "Enable brute-force login lockout and stream all VPN auth/session logs to SOC SIEM."),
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
        "ssl_vpn_score": score,
        "ssl_vpn_grade": _grade(score),
        "cisa_ed_2401_ready": mfa_enforced and modern_tls and tunnel_acl and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ssl_vpn_edge_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SSL-VPN & Remote-Access Edge Appliance Hardening Audit (CISA ED 24-01 / NIST SP 800-113)",
        "",
        f"- **Platform:** `{res['vendor']}` | **SSL-VPN Score:** **{res['ssl_vpn_score']} / 100 ({res['ssl_vpn_grade']})**",
        f"- **CISA ED 24-01 / NIST SP 800-113 Ready:** `{'YES' if res['cisa_ed_2401_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ssl-vpn-edge/audit")
async def api_network_ssl_vpn_edge_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ssl_vpn_edge(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ssl-vpn-edge/audit.md")
async def ui_network_ssl_vpn_edge_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ssl_vpn_edge(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported SSL-VPN edge audit ({res['vendor']}, {res['ssl_vpn_score']}/100)")
    return Response(
        render_ssl_vpn_edge_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ssl-vpn-edge-audit.md"'},
    )
