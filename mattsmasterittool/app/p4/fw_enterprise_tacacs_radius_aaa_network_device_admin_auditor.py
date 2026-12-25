"""Enterprise Network Device AAA (TACACS+ / RADSEC / Command Accounting) Auditor.

Evaluates firewalls, routers and switches for centralized TACACS+/RADSEC AAA,
MFA-backed privileged CLI/GUI access, per-command authorization & accounting,
encrypted management transport (SSHv2/TLS 1.3 only), and vaulted break-glass
local accounts.
Aligned with NIST SP 800-53 AC-2/AU-2/IA-2 and DISA STIG Network Infrastructure.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_AAA_DEVICE = [
    ("device_group", "Network infrastructure device group or management tier", "text"),
    ("aaa_stack", "AAA Stack (Cisco ISE TACACS+, ClearPass, FreeRADIUS RADSEC + IdP MFA)", "text"),
    ("central_tacacs_radsec_enforced", "All admin logins authenticate via centralized TACACS+ or RADSEC (no shared local)", "bool"),
    ("mfa_privileged_admin_active", "Phishing-resistant or push MFA required for all privileged CLI/GUI logins", "bool"),
    ("cmd_authz_accounting_siem", "Per-command authorization & full CLI/GUI command accounting streamed to SIEM", "bool"),
    ("sshv2_tls13_mgmt_only", "Management plane enforces SSHv2/TLS 1.3 only (Telnet, HTTP and SNMPv1/2c disabled)", "bool"),
    ("breakglass_vaulted_rotated", "Emergency local break-glass credentials vaulted in PAM with auto-rotation", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network device AAA & command-accounting findings", "text"),
]

_DEMO_AAA = [
    {
        "device_group": "prod-core-firewalls-routers-ise",
        "aaa_stack": "Cisco ISE TACACS+ + Okta MFA + CyberArk Break-Glass",
        "central_tacacs_radsec_enforced": True,
        "mfa_privileged_admin_active": True,
        "cmd_authz_accounting_siem": True,
        "sshv2_tls13_mgmt_only": True,
        "breakglass_vaulted_rotated": True,
    },
    {
        "device_group": "legacy-branch-shared-local-admin",
        "aaa_stack": "Local Shared admin/enable Passwords + SNMPv2c",
        "central_tacacs_radsec_enforced": False,
        "mfa_privileged_admin_active": False,
        "cmd_authz_accounting_siem": False,
        "sshv2_tls13_mgmt_only": False,
        "breakglass_vaulted_rotated": False,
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


def audit_network_device_aaa(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_AAA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("central_tacacs_radsec_enforced", False):
            risk += 25
            notes.append("Devices rely on shared local admin accounts instead of centralized TACACS+/RADSEC")
        if not item.get("mfa_privileged_admin_active", False):
            risk += 25
            notes.append("Privileged network device CLI/GUI logins lack MFA enforcement")
        if not item.get("cmd_authz_accounting_siem", False):
            risk += 20
            notes.append("Missing per-command authorization or SIEM command accounting audit trail")
        if not item.get("sshv2_tls13_mgmt_only", False):
            risk += 15
            notes.append("Cleartext management protocols (Telnet/HTTP/SNMPv2c) remain enabled")
        if not item.get("breakglass_vaulted_rotated", False):
            risk += 15
            notes.append("Local break-glass credentials not vaulted in PAM or rotated after use")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "device_group": str(item.get("device_group", "unknown")),
            "aaa_stack": str(item.get("aaa_stack", "unknown")),
            "central_tacacs_radsec_enforced": bool(item.get("central_tacacs_radsec_enforced", False)),
            "mfa_privileged_admin_active": bool(item.get("mfa_privileged_admin_active", False)),
            "cmd_authz_accounting_siem": bool(item.get("cmd_authz_accounting_siem", False)),
            "sshv2_tls13_mgmt_only": bool(item.get("sshv2_tls13_mgmt_only", False)),
            "breakglass_vaulted_rotated": bool(item.get("breakglass_vaulted_rotated", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_tacacs_radius_aaa_network_device_admin_auditor",
        "standards": ["NIST SP 800-53 AC-2/AU-2/IA-2", "DISA STIG Network Infrastructure"],
        "total_groups": len(results),
        "critical_groups": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Device AAA (TACACS+ / RADSEC / Command Accounting) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Device Groups Audited:** {report['total_groups']} ({report['critical_groups']} critical)",
        "",
        "| Device Group | AAA Stack | Central AAA | MFA | Cmd Acct | SSHv2/TLS1.3 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['device_group']} | {r['aaa_stack']} | "
            f"{'Yes' if r['central_tacacs_radsec_enforced'] else 'No'} | "
            f"{'Yes' if r['mfa_privileged_admin_active'] else 'No'} | "
            f"{'Yes' if r['cmd_authz_accounting_siem'] else 'No'} | "
            f"{'Yes' if r['sshv2_tls13_mgmt_only'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aaa-tacacs-radsec-device-admin/audit")
async def api_audit_device_aaa(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_network_device_aaa(body.get("items"))


@router.post("/network/aaa-tacacs-radsec-device-admin.md", response_class=PlainTextResponse)
async def md_audit_device_aaa(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_network_device_aaa(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
