"""Enterprise PAM Bastion / Jump-Host (SSH & RDP) Zero-Standing-Priv & Recording Auditor.

Evaluates jump-host and PAM bastion gateways (CyberArk PSM, Teleport, AWS SSM
Session Manager, HashiCorp Boundary) for 100% brokered SSH/RDP access, ephemeral
short-lived SSH certificates, WORM video/keystroke session recording, JIT
approval workflows, and SIEM bastion telemetry.
Aligned with NIST SP 800-53 AC-2/AC-6/AU-12 and PCI-DSS v4.0.1 Req 8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PAM_BASTION = [
    ("bastion_zone", "Production PAM bastion or jump-host access zone", "text"),
    ("pam_platform", "Platform (Teleport, CyberArk PSM, AWS SSM Session Mgr, Boundary)", "text"),
    ("zero_direct_ssh_rdp_prod", "Firewalls block direct SSH/RDP from corp LAN; 100% brokered via bastion", "bool"),
    ("ephemeral_ssh_certs_no_static", "Short-lived CA-signed SSH certs enforced (zero static authorized_keys)", "bool"),
    ("worm_session_recording_on", "Full SSH keystroke & RDP video session recordings stored in WORM archive", "bool"),
    ("jit_approval_privileged_roles", "Just-in-time ticket/peer approval required for root or Domain Admin elevation", "bool"),
    ("bastion_sessions_siem", "Session starts, command transcripts and denied escalations streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified PAM bastion, SSH/RDP & session-recording findings", "text"),
]

_DEMO_BASTION = [
    {
        "bastion_zone": "prod-dc-teleport-pam-cluster",
        "pam_platform": "Teleport Enterprise + Ephemeral SSH CA + S3 WORM",
        "zero_direct_ssh_rdp_prod": True,
        "ephemeral_ssh_certs_no_static": True,
        "worm_session_recording_on": True,
        "jit_approval_privileged_roles": True,
        "bastion_sessions_siem": True,
    },
    {
        "bastion_zone": "legacy-jumpbox-static-pem-keys",
        "pam_platform": "Shared OpenSSH Jump Host (Static Keys, No Recording)",
        "zero_direct_ssh_rdp_prod": False,
        "ephemeral_ssh_certs_no_static": False,
        "worm_session_recording_on": False,
        "jit_approval_privileged_roles": False,
        "bastion_sessions_siem": False,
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


def audit_pam_bastion_session_recording(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BASTION
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_direct_ssh_rdp_prod", False):
            risk += 25
            notes.append("Direct SSH/RDP allowed from corp workstations to prod servers (bypasses bastion)")
        if not item.get("ephemeral_ssh_certs_no_static", False):
            risk += 25
            notes.append("Static long-lived SSH keys remain on servers instead of short-lived CA certs")
        if not item.get("worm_session_recording_on", False):
            risk += 20
            notes.append("Privileged SSH/RDP sessions lack tamper-proof WORM recording")
        if not item.get("jit_approval_privileged_roles", False):
            risk += 15
            notes.append("Standing root/Domain Admin privileges lack JIT elevation workflow")
        if not item.get("bastion_sessions_siem", False):
            risk += 15
            notes.append("Bastion session metadata and escalations not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "bastion_zone": str(item.get("bastion_zone", "unknown")),
            "pam_platform": str(item.get("pam_platform", "unknown")),
            "zero_direct_ssh_rdp_prod": bool(item.get("zero_direct_ssh_rdp_prod", False)),
            "ephemeral_ssh_certs_no_static": bool(item.get("ephemeral_ssh_certs_no_static", False)),
            "worm_session_recording_on": bool(item.get("worm_session_recording_on", False)),
            "jit_approval_privileged_roles": bool(item.get("jit_approval_privileged_roles", False)),
            "bastion_sessions_siem": bool(item.get("bastion_sessions_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ssh_rdp_pam_bastion_session_recording_auditor",
        "standards": ["NIST SP 800-53 AC-2/AC-6/AU-12", "PCI-DSS v4.0.1 Req 8"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise PAM Bastion / Jump-Host (SSH & RDP) Zero-Standing-Priv Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Bastion Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Platform | Brokered Only | Ephem Certs | WORM Rec | JIT Priv | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['bastion_zone']} | {r['pam_platform']} | "
            f"{'Yes' if r['zero_direct_ssh_rdp_prod'] else 'No'} | "
            f"{'Yes' if r['ephemeral_ssh_certs_no_static'] else 'No'} | "
            f"{'Yes' if r['worm_session_recording_on'] else 'No'} | "
            f"{'Yes' if r['jit_approval_privileged_roles'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pam-bastion-ssh-rdp-session-rec/audit")
async def api_audit_pam_bastion(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pam_bastion_session_recording(body.get("items"))


@router.post("/network/pam-bastion-ssh-rdp-session-rec.md", response_class=PlainTextResponse)
async def md_audit_pam_bastion(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pam_bastion_session_recording(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
