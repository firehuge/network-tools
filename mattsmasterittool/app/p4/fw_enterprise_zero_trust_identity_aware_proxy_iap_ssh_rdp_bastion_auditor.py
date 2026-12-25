"""Enterprise Identity-Aware Proxy (IAP / Teleport / Cloudflare Access) SSH/RDP Auditor.

Evaluates bastionless identity-aware proxies replacing legacy perimeter VPNs &
jump-hosts for ephemeral short-lived (<8h) OIDC/FIDO2 SSH/TLS certificates
(zero standing static SSH keys), zero public inbound ports 22/3389, continuous
device-posture & geo-velocity checks, full SSH PTY / RDP / K8s session
recording into immutable SIEM storage, and SIEM unauthorized-access alerts.
Aligned with NIST SP 800-207 Zero Trust Architecture & CISA ZTMM v2.0.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ZTNA_IAP = [
    ("iap_access_domain", "Enterprise Identity-Aware Proxy (IAP / Teleport / Cloudflare Access) domain", "text"),
    ("iap_platform_stack", "IAP Stack (Teleport, Cloudflare Access, Google IAP, AWS Verified Access)", "text"),
    ("ephemeral_shortlived_certs", "Ephemeral (<8h) OIDC/FIDO2-issued SSH/TLS certificates replace standing static keys", "bool"),
    ("zero_public_ssh_rdp_ports", "Zero public inbound TCP 22 (SSH) or TCP 3389 (RDP) exposed on internet edge FWs", "bool"),
    ("device_posture_recheck_active", "Continuous EDR/MDM device-posture & impossible-travel checks enforced per session", "bool"),
    ("full_pty_rdp_session_recorded", "100% of privileged SSH PTY, RDP & K8s exec sessions recorded to immutable audit store", "bool"),
    ("iap_deny_cert_anomaly_siem", "IAP access denials, posture failures & anomalous cert issuances alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Identity-Aware Proxy (IAP) bastionless SSH/RDP findings", "text"),
]

_DEMO_IAP = [
    {
        "iap_access_domain": "prod-teleport-fido2-ephemeral-ssh-rdp",
        "iap_platform_stack": "Teleport Enterprise + Okta FIDO2 (4h Ephemeral Certs + Zero Port 22/3389 + Recorded)",
        "ephemeral_shortlived_certs": True,
        "zero_public_ssh_rdp_ports": True,
        "device_posture_recheck_active": True,
        "full_pty_rdp_session_recorded": True,
        "iap_deny_cert_anomaly_siem": True,
    },
    {
        "iap_access_domain": "legacy-public-jumpbox-static-pem-keys",
        "iap_platform_stack": "Public Bastion TCP 22/3389 (Shared Permanent .pem Keys / No Posture / No Recording)",
        "ephemeral_shortlived_certs": False,
        "zero_public_ssh_rdp_ports": False,
        "device_posture_recheck_active": False,
        "full_pty_rdp_session_recorded": False,
        "iap_deny_cert_anomaly_siem": False,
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


def audit_ztna_iap_teleport_ssh_rdp(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IAP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_public_ssh_rdp_ports", False):
            risk += 30
            notes.append("Internet-exposed SSH (22) or RDP (3389) ports invite continuous credential stuffing & zero-day exploits")
        if not item.get("ephemeral_shortlived_certs", False):
            risk += 25
            notes.append("Long-lived static SSH private keys on engineer laptops grant permanent lateral access if stolen")
        if not item.get("device_posture_recheck_active", False):
            risk += 20
            notes.append("Missing device-posture gating allows unmanaged or EDR-disabled endpoints into production infrastructure")
        if not item.get("full_pty_rdp_session_recorded", False):
            risk += 15
            notes.append("Unrecorded privileged SSH/RDP sessions eliminate forensic replay during insider/breach investigations")
        if not item.get("iap_deny_cert_anomaly_siem", False):
            risk += 10
            notes.append("IAP policy denials and ephemeral certificate anomalies not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "iap_access_domain": str(item.get("iap_access_domain", "unknown")),
            "iap_platform_stack": str(item.get("iap_platform_stack", "unknown")),
            "ephemeral_shortlived_certs": bool(item.get("ephemeral_shortlived_certs", False)),
            "zero_public_ssh_rdp_ports": bool(item.get("zero_public_ssh_rdp_ports", False)),
            "device_posture_recheck_active": bool(item.get("device_posture_recheck_active", False)),
            "full_pty_rdp_session_recorded": bool(item.get("full_pty_rdp_session_recorded", False)),
            "iap_deny_cert_anomaly_siem": bool(item.get("iap_deny_cert_anomaly_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_zero_trust_identity_aware_proxy_iap_ssh_rdp_bastion_auditor",
        "standards": ["NIST SP 800-207 Zero Trust", "CISA ZTMM v2.0"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Identity-Aware Proxy (IAP / Teleport / Cloudflare Access) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IAP Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| IAP Domain | Stack | <8h Certs | No 22/3389 | Posture | Recorded | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['iap_access_domain']} | {r['iap_platform_stack']} | "
            f"{'Yes' if r['ephemeral_shortlived_certs'] else 'No'} | "
            f"{'Yes' if r['zero_public_ssh_rdp_ports'] else 'No'} | "
            f"{'Yes' if r['device_posture_recheck_active'] else 'No'} | "
            f"{'Yes' if r['full_pty_rdp_session_recorded'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ztna-iap-teleport-ssh-rdp-sec/audit")
async def api_audit_ztna_iap(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ztna_iap_teleport_ssh_rdp(body.get("items"))


@router.post("/network/ztna-iap-teleport-ssh-rdp-sec.md", response_class=PlainTextResponse)
async def md_audit_ztna_iap(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ztna_iap_teleport_ssh_rdp(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
