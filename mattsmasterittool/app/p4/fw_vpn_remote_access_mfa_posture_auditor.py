"""Remote Access VPN MFA, Device Posture & Split-Tunnel Auditor.

Evaluates remote-access VPN portals and gateways (GlobalProtect, AnyConnect,
FortiClient, WireGuard) for phishing-resistant MFA (FIDO2/PIV/CAC), HIP device
posture checks, split-tunnel risk on privileged/CUI groups, session timeouts,
and legacy IKEv1/SSLv3/DTLS 1.0 fallback against NIST SP 800-46r2, CMMC IA-L2,
and OMB M-22-09.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_RA_VPN = [
    ("gateway_id", "Remote-access VPN gateway identifier", "text"),
    ("platform", "VPN platform (GlobalProtect/AnyConnect/FortiClient/WireGuard)", "text"),
    ("mfa_strength", "MFA tier (phishing_resistant/totp_push/sms/none)", "enum"),
    ("hip_posture_enforced", "Endpoint HIP/EDR/disk-encryption posture enforced", "bool"),
    ("split_tunnel_privileged", "Split-tunnel enabled for privileged or CUI groups", "bool"),
    ("idle_timeout_min", "Idle session disconnect timeout in minutes", "int"),
    ("legacy_proto_enabled", "Legacy IKEv1 / TLS 1.0-1.1 / DTLS 1.0 fallback enabled", "bool"),
    ("score", "Remote-access VPN security score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified remote-access VPN gaps", "list"),
]

_SAMPLE_GATEWAYS: list[dict[str, Any]] = [
    {
        "gateway_id": "vpn-us-east-gp-01",
        "platform": "GlobalProtect",
        "mfa_strength": "phishing_resistant",
        "hip_posture_enforced": True,
        "split_tunnel_privileged": False,
        "idle_timeout_min": 15,
        "legacy_proto_enabled": False,
    },
    {
        "gateway_id": "vpn-us-west-ac-02",
        "platform": "AnyConnect",
        "mfa_strength": "totp_push",
        "hip_posture_enforced": False,
        "split_tunnel_privileged": True,
        "idle_timeout_min": 60,
        "legacy_proto_enabled": False,
    },
    {
        "gateway_id": "vpn-contractor-fg-03",
        "platform": "FortiClient",
        "mfa_strength": "none",
        "hip_posture_enforced": False,
        "split_tunnel_privileged": True,
        "idle_timeout_min": 480,
        "legacy_proto_enabled": True,
    },
]


def audit_remote_access_vpn(gateways: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = gateways if isinstance(gateways, list) and gateways else _SAMPLE_GATEWAYS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, gw in enumerate(items):
        gw_id = str(gw.get("gateway_id") or f"vpn-gw-{idx + 1}")
        platform = str(gw.get("platform") or "unknown")
        mfa = str(gw.get("mfa_strength") or "none").lower()
        hip = bool(gw.get("hip_posture_enforced", False))
        split_priv = bool(gw.get("split_tunnel_privileged", False))
        idle_min = int(gw.get("idle_timeout_min", 60))
        legacy = bool(gw.get("legacy_proto_enabled", False))

        score = 100
        findings: list[str] = []

        if mfa == "none":
            score -= 45
            findings.append("No MFA enforced on remote-access VPN (critical CMMC IA-L2 / OMB M-22-09 failure)")
        elif mfa == "sms":
            score -= 25
            findings.append("SMS OTP is vulnerable to SIM-swap/phishing; upgrade to FIDO2/PIV/CAC")
        elif mfa != "phishing_resistant":
            score -= 10
            findings.append("TOTP/push MFA lacks FIDO2/PIV phishing resistance required by OMB M-22-09")
        if not hip:
            score -= 20
            findings.append("Endpoint HIP/EDR/disk-encryption posture check not enforced before tunnel grant")
        if split_priv:
            score -= 20
            findings.append("Split-tunnel enabled for privileged/CUI user group (NIST SP 800-46r2 risk)")
        if idle_min > 30:
            score -= 10
            findings.append(f"Idle timeout ({idle_min} min) exceeds 30-minute federal session-lock ceiling")
        if legacy:
            score -= 25
            findings.append("Legacy IKEv1 / TLS 1.0-1.1 / DTLS 1.0 protocol fallback enabled")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "gateway_id": gw_id,
                "platform": platform,
                "mfa_strength": mfa,
                "hip_posture_enforced": hip,
                "split_tunnel_privileged": split_priv,
                "idle_timeout_min": idle_min,
                "legacy_proto_enabled": legacy,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST SP 800-46r2 / OMB M-22-09 / CMMC IA-L2",
        "gateways_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_remote_access_vpn_md(report: dict[str, Any]) -> str:
    lines = [
        "# Remote Access VPN MFA, Device Posture & Split-Tunnel Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        f"- **Gateways Audited:** {report['gateways_audited']} (Critical Fails: {report['critical_fail_count']})",
        "",
        "| Gateway | Platform | MFA | HIP Posture | Priv Split-Tunnel | Idle (m) | Legacy Proto | Score | Status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['gateway_id']} | {r['platform']} | {r['mfa_strength']} | {r['hip_posture_enforced']} | "
            f"{r['split_tunnel_privileged']} | {r['idle_timeout_min']} | {r['legacy_proto_enabled']} | "
            f"{r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/vpn-remote-access-mfa-posture/audit")
async def api_audit_remote_access_vpn(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_remote_access_vpn(body.get("gateways")))


@router.post("/network/vpn-remote-access-mfa-posture/audit.md")
async def ui_audit_remote_access_vpn_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_remote_access_vpn_md(audit_remote_access_vpn(body.get("gateways"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
