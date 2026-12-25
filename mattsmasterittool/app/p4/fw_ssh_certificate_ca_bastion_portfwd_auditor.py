"""SSH Certificate Authority, Short-Lived Certs & Port-Forwarding Perimeter Auditor.

Evaluates SSH bastion and server access planes for ephemeral SSH CA certificates
(<=8h TTL), disabled TCP/agent port-forwarding, zero direct internet/user-LAN
port 22 exposure, FIDO2 hardware-key authentication, and full session recording.
Aligned with NIST SP 800-53 IA-2, CIS SSH Benchmarks, and CISA Zero Trust.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SSH_CA = [
    ("ssh_domain", "SSH bastion or server access domain name", "text"),
    ("ssh_platform", "Platform (Teleport, Vault SSH CA, AWS SSM, OpenSSH CA)", "text"),
    ("ephemeral_ssh_ca_certs", "Short-lived SSH CA certificates (<=8h TTL) replace static keys", "bool"),
    ("port_agent_fwd_disabled", "TCP port-forwarding and ssh-agent forwarding disabled on bastions", "bool"),
    ("zero_direct_port22_exposed", "Port 22 blocked from internet and corporate user VLANs", "bool"),
    ("fido2_hardware_mfa", "FIDO2/WebAuthn hardware key touch enforced for SSH issuance", "bool"),
    ("session_recording_to_siem", "Full TTY session recordings and exec logs shipped to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SSH CA and bastion perimeter findings", "text"),
]

_DEMO_SSH = [
    {
        "ssh_domain": "prod-teleport-ssh-ca-mesh",
        "ssh_platform": "Teleport + Vault SSH CA",
        "ephemeral_ssh_ca_certs": True,
        "port_agent_fwd_disabled": True,
        "zero_direct_port22_exposed": True,
        "fido2_hardware_mfa": True,
        "session_recording_to_siem": True,
    },
    {
        "ssh_domain": "legacy-static-key-jumpbox",
        "ssh_platform": "OpenSSH Static Authorized Keys",
        "ephemeral_ssh_ca_certs": False,
        "port_agent_fwd_disabled": False,
        "zero_direct_port22_exposed": False,
        "fido2_hardware_mfa": False,
        "session_recording_to_siem": False,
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


def audit_ssh_ca_bastion_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SSH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ephemeral_ssh_ca_certs", False):
            risk += 25
            notes.append("Long-lived static SSH keys used instead of ephemeral CA certs")
        if not item.get("port_agent_fwd_disabled", False):
            risk += 20
            notes.append("SSH TCP port-forwarding or agent-forwarding enabled (pivot risk)")
        if not item.get("zero_direct_port22_exposed", False):
            risk += 25
            notes.append("Direct SSH port 22 reachable outside hardened bastion")
        if not item.get("fido2_hardware_mfa", False):
            risk += 15
            notes.append("SSH certificate issuance lacks phishing-resistant FIDO2 MFA")
        if not item.get("session_recording_to_siem", False):
            risk += 15
            notes.append("SSH bastion sessions lack immutable TTY recording to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ssh_domain": str(item.get("ssh_domain", "unknown")),
            "ssh_platform": str(item.get("ssh_platform", "unknown")),
            "ephemeral_ssh_ca_certs": bool(item.get("ephemeral_ssh_ca_certs", False)),
            "port_agent_fwd_disabled": bool(item.get("port_agent_fwd_disabled", False)),
            "zero_direct_port22_exposed": bool(item.get("zero_direct_port22_exposed", False)),
            "fido2_hardware_mfa": bool(item.get("fido2_hardware_mfa", False)),
            "session_recording_to_siem": bool(item.get("session_recording_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_ssh_certificate_ca_bastion_portfwd_auditor",
        "standards": ["NIST SP 800-53 IA-2", "CIS SSH Benchmarks", "CISA Zero Trust"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# SSH Certificate Authority & Bastion Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SSH Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| SSH Domain | Platform | Ephemeral CA | No Fwd | No Direct 22 | FIDO2 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ssh_domain']} | {r['ssh_platform']} | "
            f"{'Yes' if r['ephemeral_ssh_ca_certs'] else 'No'} | "
            f"{'Yes' if r['port_agent_fwd_disabled'] else 'No'} | "
            f"{'Yes' if r['zero_direct_port22_exposed'] else 'No'} | "
            f"{'Yes' if r['fido2_hardware_mfa'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ssh-cert-ca-bastion-perimeter/audit")
async def api_audit_ssh_ca(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ssh_ca_bastion_perimeter(body.get("items"))


@router.post("/network/ssh-cert-ca-bastion-perimeter.md", response_class=PlainTextResponse)
async def md_audit_ssh_ca(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ssh_ca_bastion_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
