"""Enterprise Network AAA (TACACS+ / RadSec TLS) & Firewall Admin MFA Auditor.

Evaluates network AAA fabrics (Cisco ISE, Aruba ClearPass, FreeRADIUS/RadSec)
for encrypted TACACS+ / RadSec (RFC 6614 TLS) replacing cleartext RADIUS UDP,
hardware FIDO2/SAML/TOTP MFA on all firewall/router/switch admin logins,
per-command RBAC authorization + accounting (zero shared admin passwords),
PAM-vaulted break-glass accounts, and SIEM AAA-anomaly alerting.
Aligned with RFC 6614 (RadSec), NIST SP 800-53 IA-2/AC-6 & DISA STIG AAA.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_AAA_RADSEC = [
    ("aaa_fabric_domain", "Enterprise network AAA cluster or firewall admin domain", "text"),
    ("aaa_platform", "AAA Stack (Cisco ISE TACACS+/RadSec, Aruba ClearPass, Okta SAML+FIDO2)", "text"),
    ("radsec_tls_or_tacacs_encrypted", "AAA transport enforces RadSec (RFC 6614 TLS) or TACACS+ TLS (no cleartext UDP RADIUS)", "bool"),
    ("admin_mfa_enforced_all_gear", "Phishing-resistant MFA (FIDO2/SAML/PIV) enforced on 100% of firewall/switch admin logins", "bool"),
    ("per_command_rbac_accounting", "Per-command TACACS+ RBAC authorization + full command accounting (zero shared admin logins)", "bool"),
    ("breakglass_pam_vaulted_rotated", "Local break-glass emergency account vaulted in PAM with auto-rotation after check-in", "bool"),
    ("aaa_failures_config_diffs_siem", "Failed admin AAA attempts, priv-escalation & config commits stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network AAA (TACACS+/RadSec) & admin MFA findings", "text"),
]

_DEMO_AAA = [
    {
        "aaa_fabric_domain": "prod-ise-tacacs-radsec-fido2-mfa",
        "aaa_platform": "Cisco ISE HA + RadSec TLS + Okta FIDO2 MFA + CyberArk Break-Glass",
        "radsec_tls_or_tacacs_encrypted": True,
        "admin_mfa_enforced_all_gear": True,
        "per_command_rbac_accounting": True,
        "breakglass_pam_vaulted_rotated": True,
        "aaa_failures_config_diffs_siem": True,
    },
    {
        "aaa_fabric_domain": "legacy-shared-enable-cleartext-radius",
        "aaa_platform": "Shared Local Admin / Cleartext UDP RADIUS (No MFA / No Command Accounting)",
        "radsec_tls_or_tacacs_encrypted": False,
        "admin_mfa_enforced_all_gear": False,
        "per_command_rbac_accounting": False,
        "breakglass_pam_vaulted_rotated": False,
        "aaa_failures_config_diffs_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_aaa_tacacs_radsec_mfa(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_AAA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("admin_mfa_enforced_all_gear", False):
            risk += 30
            notes.append("Firewall/router admin logins lack MFA (single stolen password compromises entire perimeter)")
        if not item.get("per_command_rbac_accounting", False):
            risk += 25
            notes.append("Shared admin/enable accounts without per-command accounting eliminate individual attribution")
        if not item.get("radsec_tls_or_tacacs_encrypted", False):
            risk += 20
            notes.append("Legacy cleartext UDP RADIUS (MD5) vulnerable to Blast-RADIUS / credential interception")
        if not item.get("breakglass_pam_vaulted_rotated", False):
            risk += 15
            notes.append("Static unrotated local break-glass passwords remain valid across staff turnover")
        if not item.get("aaa_failures_config_diffs_siem", False):
            risk += 10
            notes.append("AAA admin login failures and CLI config changes not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "aaa_fabric_domain": str(item.get("aaa_fabric_domain", "unknown")),
            "aaa_platform": str(item.get("aaa_platform", "unknown")),
            "radsec_tls_or_tacacs_encrypted": bool(item.get("radsec_tls_or_tacacs_encrypted", False)),
            "admin_mfa_enforced_all_gear": bool(item.get("admin_mfa_enforced_all_gear", False)),
            "per_command_rbac_accounting": bool(item.get("per_command_rbac_accounting", False)),
            "breakglass_pam_vaulted_rotated": bool(item.get("breakglass_pam_vaulted_rotated", False)),
            "aaa_failures_config_diffs_siem": bool(item.get("aaa_failures_config_diffs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_radius_tacacs_aaa_radsec_tls_network_admin_mfa_auditor",
        "standards": ["RFC 6614 (RadSec TLS)", "NIST SP 800-53 IA-2/AC-6", "DISA STIG Network AAA"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network AAA (TACACS+ / RadSec TLS) & Firewall Admin MFA Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **AAA Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| AAA Domain | Platform | RadSec/TLS | Admin MFA | Cmd RBAC | PAM Breakglass | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['aaa_fabric_domain']} | {r['aaa_platform']} | "
            f"{'Yes' if r['radsec_tls_or_tacacs_encrypted'] else 'No'} | "
            f"{'Yes' if r['admin_mfa_enforced_all_gear'] else 'No'} | "
            f"{'Yes' if r['per_command_rbac_accounting'] else 'No'} | "
            f"{'Yes' if r['breakglass_pam_vaulted_rotated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aaa-tacacs-radsec-admin-mfa/audit")
async def api_audit_aaa_radsec(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_aaa_tacacs_radsec_mfa(body.get("items"))


@router.post("/network/aaa-tacacs-radsec-admin-mfa.md", response_class=PlainTextResponse)
async def md_audit_aaa_radsec(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_aaa_tacacs_radsec_mfa(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
