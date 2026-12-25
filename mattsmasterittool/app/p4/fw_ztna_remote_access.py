"""Multi-Vendor ZTNA, GlobalProtect & Remote-Access VPN Security Auditor (CISA ZTMM / NIST SP 800-46r2).

Audits remote-access VPN and ZTNA gateway configurations across PAN-OS GlobalProtect,
FortiGate SSL-VPN/ZTNA, Cisco AnyConnect/Secure Client, pfSense OpenVPN/WireGuard, and F5 APM:
- Phishing-resistant MFA / SAML / X.509 client-certificate authentication (OMB M-22-09).
- Endpoint Host Information Profile (HIP) / device posture verification.
- Modern TLS 1.2/1.3 portal/gateway encryption (no legacy SSLv3/TLS 1.0/1.1).
- Idle and absolute session timeouts (NIST SP 800-53 AC-12).
- Split-tunnel / always-on / full-tunnel enforcement.
- Least-privilege per-app/group access (flags unrestricted any-to-any VPN access).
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

COLS_ZTNA_REMOTE = (
    ("vendor", "Detected or specified ZTNA / VPN gateway vendor"),
    ("ztna_score", "CISA ZTMM & NIST SP 800-46r2 remote-access security score (0-100)", "int"),
    ("ztna_grade", "ZTNA / remote-access letter grade (A-F)"),
    ("ztna_ready", "Whether the remote-access gateway meets OMB M-22-09 & CISA ZTMM baseline", "bool"),
    ("checks", "Per-control ZTNA & remote-access security check outcomes", "list"),
    ("recommendations", "Prioritized ZTNA & remote-access hardening actions", "list"),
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
    if "global-protect" in low or "hip-profiles" in low:
        return "panos"
    if "config vpn ssl" in low or "ztna-ems-tag" in low or "access-proxy" in low:
        return "fortigate"
    if "webvpn" in low or "tunnel-group" in low or "anyconnect" in low:
        return "iosxe"
    if "<openvpn>" in low or "openvpn" in low:
        return "pfsense"
    if "apm profile" in low or "access policy" in low:
        return "f5"
    return "generic"


def audit_ztna_remote_access(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit ZTNA / GlobalProtect / SSL-VPN remote-access configuration."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty ZTNA/remote-access gateway configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    mfa_cert = bool(re.search(r"\b(?:saml|certificate-profile|client-cert|two-factor|mfa|smartcard|fido|radius-mfa|reqclientcert\s+enable)\b", low))
    hip_posture = bool(re.search(r"\b(?:hip-profiles|hip-objects|host-check|ztna-ems-tag|endpoint-compliance|device-posture|dap-policy)\b", low))
    legacy_tls = bool(re.search(r"\b(?:sslv3|tls1-0|tls1\.0|tls1-1|tls1\.1|ssl-min-proto-ver\s+tls1-0|ssl-min-proto-ver\s+tls1-1)\b", low))
    timeouts = bool(re.search(r"\b(?:inactivity-logout|idle-timeout|login-lifetime|auth-timeout|vpn-idle-timeout|session-timeout)\b", low))
    tunnel_ctrl = bool(re.search(r"\b(?:no-direct-access-to-local-network\s+yes|always-on|full-tunnel|split-tunneling\s+disable|split-tunnel-policy\s+tunnelall)\b", low))
    wide_vpn = bool(re.search(r"\b(?:destination\s+any.*application\s+any.*action\s+allow|permit\s+ip\s+any\s+any|dstaddr\s+\"?all\"?.*service\s+\"?all\"?)\b", low, re.S))

    checks: list[dict[str, Any]] = [
        {"check": "phishing_resistant_mfa_or_cert", "status": "pass" if mfa_cert else "fail", "detail": "SAML / MFA / X.509 client-certificate auth configured (OMB M-22-09)" if mfa_cert else "No SAML, MFA, or X.509 client-certificate authentication detected"},
        {"check": "endpoint_hip_posture_check", "status": "pass" if hip_posture else "fail", "detail": "Endpoint HIP / ZTNA device posture verification configured" if hip_posture else "No endpoint HIP / host-check / device posture verification detected"},
        {"check": "modern_tls_portal_gateway", "status": "fail" if legacy_tls else "pass", "detail": "Legacy SSLv3/TLS 1.0/1.1 enabled on VPN/ZTNA portal" if legacy_tls else "No deprecated SSLv3/TLS 1.0/1.1 detected on VPN/ZTNA portal"},
        {"check": "session_idle_max_timeouts", "status": "pass" if timeouts else "warn", "detail": "Session idle / maximum lifetime timeouts configured (NIST AC-12)" if timeouts else "Session idle/max timeouts not explicitly configured"},
        {"check": "tunnel_split_always_on_guard", "status": "pass" if tunnel_ctrl else "warn", "detail": "Full-tunnel / always-on / local-network isolation configured" if tunnel_ctrl else "Always-on or split-tunnel guard not explicitly detected"},
        {"check": "least_privilege_vpn_access", "status": "fail" if wide_vpn else "pass", "detail": "Unrestricted any-to-any remote-access policy detected" if wide_vpn else "No unrestricted any-to-any remote-access policy detected"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "phishing_resistant_mfa_or_cert": (30, "Require SAML SSO with phishing-resistant MFA (FIDO2/PIV) or X.509 machine/user certs (OMB M-22-09)."),
        "endpoint_hip_posture_check": (22, "Enforce HIP / EMS / host-check device posture verification before permitting corporate access."),
        "modern_tls_portal_gateway": (20, "Disable SSLv3, TLS 1.0, and TLS 1.1 on all remote-access portals and gateways."),
        "session_idle_max_timeouts": (10, "Configure idle inactivity logout and maximum session lifetime limits (NIST SP 800-53 AC-12)."),
        "tunnel_split_always_on_guard": (8, "Enforce always-on / full-tunnel inspection or explicit SaaS-only split-tunnel allow-lists."),
        "least_privilege_vpn_access": (15, "Replace broad any-to-any remote-access rules with per-application ZTNA / group-scoped policies."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "ztna_score": score,
        "ztna_grade": _grade(score),
        "ztna_ready": mfa_cert and hip_posture and (not legacy_tls) and (not wide_vpn) and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_ztna_remote_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# CISA ZTMM & NIST SP 800-46r2 ZTNA / Remote-Access Security Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **ZTNA / Remote-Access Score:** **{res['ztna_score']} / 100 ({res['ztna_grade']})**",
        f"- **ZTNA Ready:** `{'YES' if res['ztna_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/ztna-remote-access/audit")
async def api_network_ztna_remote_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_ztna_remote_access(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/ztna-remote-access/audit.md")
async def ui_network_ztna_remote_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_ztna_remote_access(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported CISA ZTMM remote-access audit ({res['vendor']}, {res['ztna_score']}/100)")
    return Response(
        render_ztna_remote_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ztna-remote-access-audit.md"'},
    )
