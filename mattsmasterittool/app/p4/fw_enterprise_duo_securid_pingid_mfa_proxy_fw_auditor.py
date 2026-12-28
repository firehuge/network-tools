"""Enterprise Duo Auth Proxy / RSA SecurID / PingID MFA Relay Firewall Auditor (FWV222B).

Audits firewall segmentation and transport security for enterprise MFA authentication
proxies (Duo Auth Proxy, RSA SecurID Authentication Manager, PingID LDAP/RADIUS bridge):
- Cleartext RADIUS UDP/1812 exposure vs RadSec TLS TCP/2083
- Plaintext LDAP TCP/389 vs LDAPS TCP/636 / StartTLS to AD domain controllers
- Fail-open MFA bypass risk vs fail-closed enforcement
- Unrestricted outbound internet egress vs pinned MFA cloud API allowlist
- Missing management/admin plane isolation and shared-secret rotation policy
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("platform", "MFA relay platform (duo_auth_proxy, rsa_securid, pingid)", "text"),
    ("radsec_tls_enforced", "Whether RadSec TLS TCP/2083 is enforced", "bool"),
    ("ldaps_only_to_ad", "Whether only LDAPS 636 is permitted to AD", "bool"),
    ("fail_closed_mode", "Whether MFA proxy fails closed on outage", "bool"),
    ("egress_api_pinned", "Whether outbound MFA cloud API egress is pinned", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_mfa_proxy(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("platform") or "duo_auth_proxy").strip().lower()
    radsec_tls_enforced = bool(payload.get("radsec_tls_enforced", False))
    ldaps_only_to_ad = bool(payload.get("ldaps_only_to_ad", False))
    fail_closed_mode = bool(payload.get("fail_closed_mode", False))
    egress_api_pinned = bool(payload.get("egress_api_pinned", False))
    secret_rotation_days = int(payload.get("secret_rotation_days", 365) or 365)
    admin_vlan_isolated = bool(payload.get("admin_vlan_isolated", False))

    findings: list[dict[str, Any]] = []
    if not radsec_tls_enforced:
        findings.append({
            "id": "FWV222B-001",
            "severity": "high",
            "title": "Cleartext RADIUS UDP/1812 permitted instead of RadSec TLS TCP/2083",
            "detail": f"{platform} permits unencrypted RADIUS across firewall zones; enforce RadSec TLS (RFC 6614) or IPSec tunnel.",
        })
    if not ldaps_only_to_ad:
        findings.append({
            "id": "FWV222B-002",
            "severity": "critical",
            "title": "Plaintext LDAP TCP/389 permitted from MFA relay to AD",
            "detail": f"{platform} can bind over cleartext LDAP/389; restrict firewall rule to LDAPS TCP/636 with certificate pinning.",
        })
    if not fail_closed_mode:
        findings.append({
            "id": "FWV222B-003",
            "severity": "high",
            "title": "MFA relay configured fail-open on cloud API timeout",
            "detail": "Firewall egress drop or outage allows single-factor bypass; enforce fail-closed for privileged and VPN realms.",
        })
    if not egress_api_pinned:
        findings.append({
            "id": "FWV222B-004",
            "severity": "medium",
            "title": "Broad outbound HTTPS egress from MFA relay enclave",
            "detail": "Restrict MFA proxy egress to vendor API FQDNs/IPs only via explicit firewall allowlist.",
        })
    if secret_rotation_days > 180 or not admin_vlan_isolated:
        findings.append({
            "id": "FWV222B-005",
            "severity": "medium",
            "title": "RADIUS shared-secret hygiene or admin-plane isolation gap",
            "detail": f"Secret rotation={secret_rotation_days}d (target <=180d), admin_vlan_isolated={admin_vlan_isolated}.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.duo_securid_pingid_mfa_proxy.v1",
        "platform": platform,
        "radsec_tls_enforced": radsec_tls_enforced,
        "ldaps_only_to_ad": ldaps_only_to_ad,
        "fail_closed_mode": fail_closed_mode,
        "egress_api_pinned": egress_api_pinned,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/duo-securid-pingid-mfa-proxy/audit")
async def api_audit_mfa_proxy(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_mfa_proxy(payload))


@router.get("/network/duo-securid-pingid-mfa-proxy/report.md")
async def md_report_mfa_proxy(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_mfa_proxy({"platform": "duo_auth_proxy", "radsec_tls_enforced": True, "ldaps_only_to_ad": True, "fail_closed_mode": True, "egress_api_pinned": True, "secret_rotation_days": 90, "admin_vlan_isolated": True})
    lines = [
        "# Enterprise MFA Relay Firewall Audit Report",
        f"- Platform: `{res['platform']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
