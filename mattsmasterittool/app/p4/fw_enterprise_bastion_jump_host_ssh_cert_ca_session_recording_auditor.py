"""Enterprise Network Bastion / Jump-Host Ephemeral SSH-CA & Recording Auditor.

Evaluates bastion and PAM jump-host fleets (Teleport, HashiCorp Boundary,
CyberArk PSM, AWS SSM) for short-lived ephemeral SSH certs (<=8h, zero static
authorized_keys sprawl), hardware MFA + JIT ticket elevation, immutable real-
time terminal/RDP session recording, zero direct SSH/RDP to prod hosts, and SIEM.
Aligned with NIST SP 800-53 AC-2/AU-12, PCI-DSS v4.0 & Zero Trust PAM.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BASTION_CA = [
    ("bastion_enclave", "Enterprise bastion / jump-host cluster or privileged access tier", "text"),
    ("bastion_platform", "Bastion / PAM Stack (Teleport SSH-CA, HashiCorp Boundary, CyberArk PSM, AWS SSM)", "text"),
    ("ephemeral_ssh_certs_under_8h", "Short-lived ephemeral SSH certificates (<=8h TTL) replace static authorized_keys", "bool"),
    ("mfa_jit_ticket_required", "Privileged bastion elevation requires FIDO2 MFA + JIT change-ticket approval", "bool"),
    ("immutable_session_recording", "100% of SSH/RDP jump sessions recorded with searchable keystroke/command transcripts", "bool"),
    ("zero_direct_ssh_rdp_to_targets", "Prod servers/firewalls accept SSH/RDP strictly from bastion IPs (zero direct internet/corp)", "bool"),
    ("root_shell_commands_siem", "Privileged sudo/root commands and unauthorized bastion probes stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified bastion / jump-host SSH-CA & session-recording findings", "text"),
]

_DEMO_BASTION = [
    {
        "bastion_enclave": "prod-teleport-ephemeral-sshca-pam",
        "bastion_platform": "Teleport Enterprise (<=8h SSH-CA + FIDO2 JIT + Immutable Session Recording)",
        "ephemeral_ssh_certs_under_8h": True,
        "mfa_jit_ticket_required": True,
        "immutable_session_recording": True,
        "zero_direct_ssh_rdp_to_targets": True,
        "root_shell_commands_siem": True,
    },
    {
        "bastion_enclave": "legacy-shared-linux-jumpbox-static-keys",
        "bastion_platform": "Shared OpenSSH Jumpbox (Unrotated Static Keys / No Recording / Direct Prod SSH)",
        "ephemeral_ssh_certs_under_8h": False,
        "mfa_jit_ticket_required": False,
        "immutable_session_recording": False,
        "zero_direct_ssh_rdp_to_targets": False,
        "root_shell_commands_siem": False,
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


def audit_bastion_ssh_ca_recording(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BASTION
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ephemeral_ssh_certs_under_8h", False):
            risk += 25
            notes.append("Static long-lived SSH keys persist across offboarding and enable silent persistence")
        if not item.get("mfa_jit_ticket_required", False):
            risk += 25
            notes.append("Standing bastion access without FIDO2 MFA and JIT approval increases compromise blast radius")
        if not item.get("zero_direct_ssh_rdp_to_targets", False):
            risk += 20
            notes.append("Target prod servers accept direct SSH/RDP bypassing bastion controls and recording")
        if not item.get("immutable_session_recording", False):
            risk += 20
            notes.append("Unrecorded privileged jump sessions eliminate forensic audit trail for insider/IR review")
        if not item.get("root_shell_commands_siem", False):
            risk += 10
            notes.append("Privileged bastion shell commands and anomalies not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "bastion_enclave": str(item.get("bastion_enclave", "unknown")),
            "bastion_platform": str(item.get("bastion_platform", "unknown")),
            "ephemeral_ssh_certs_under_8h": bool(item.get("ephemeral_ssh_certs_under_8h", False)),
            "mfa_jit_ticket_required": bool(item.get("mfa_jit_ticket_required", False)),
            "immutable_session_recording": bool(item.get("immutable_session_recording", False)),
            "zero_direct_ssh_rdp_to_targets": bool(item.get("zero_direct_ssh_rdp_to_targets", False)),
            "root_shell_commands_siem": bool(item.get("root_shell_commands_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bastion_jump_host_ssh_cert_ca_session_recording_auditor",
        "standards": ["NIST SP 800-53 AC-2/AU-12", "PCI-DSS v4.0", "Zero Trust PAM"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Bastion / Jump-Host Ephemeral SSH-CA & Recording Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Bastion Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Bastion Enclave | Platform | <=8h SSH-CA | MFA+JIT | Recording | No Direct | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['bastion_enclave']} | {r['bastion_platform']} | "
            f"{'Yes' if r['ephemeral_ssh_certs_under_8h'] else 'No'} | "
            f"{'Yes' if r['mfa_jit_ticket_required'] else 'No'} | "
            f"{'Yes' if r['immutable_session_recording'] else 'No'} | "
            f"{'Yes' if r['zero_direct_ssh_rdp_to_targets'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bastion-ssh-ca-session-rec-audit/audit")
async def api_audit_bastion_ca(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bastion_ssh_ca_recording(body.get("items"))


@router.post("/network/bastion-ssh-ca-session-rec-audit.md", response_class=PlainTextResponse)
async def md_audit_bastion_ca(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bastion_ssh_ca_recording(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
