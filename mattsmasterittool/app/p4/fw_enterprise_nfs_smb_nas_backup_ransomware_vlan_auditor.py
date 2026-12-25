"""Enterprise NAS & Backup Repository Anti-Ransomware Network Isolation Auditor.

Evaluates Veeam, Rubrik, Cohesity, and enterprise NAS backup planes for
non-AD-joined backup VLAN isolation, blocked user-VLAN SMB/RDP/SSH access,
immutable air-gap vault mTLS sync, PAM+MFA backup console locks, and SIEM
alerts on bulk delete or snapshot-tampering anomalies.
Aligned with NIST SP 800-53 CP-9, CISA StopRansomware, and ISO 27001.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BKP_ISO = [
    ("backup_enclave", "Enterprise backup repository or NAS enclave name", "text"),
    ("backup_vendor", "Platform (Veeam Hardened Repo, Rubrik, Cohesity, NetApp SnapLock)", "text"),
    ("non_ad_isolated_vlan", "Backup repo runs on dedicated non-AD-joined VLAN with deny-all default", "bool"),
    ("user_smb_rdp_ssh_blocked", "Firewall blocks SMB/445, RDP/3389 and SSH/22 from user/server VLANs", "bool"),
    ("immutable_airgap_mtls_sync", "Offsite immutable/object-lock vault replication uses mTLS pull-only", "bool"),
    ("console_pam_mfa_dual_custody", "Backup admin console locked to PAM + MFA with dual-custody delete", "bool"),
    ("bulk_delete_anomaly_siem", "Mass snapshot deletion or encryption anomalies alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified backup anti-ransomware network isolation findings", "text"),
]

_DEMO_BKP_ISO = [
    {
        "backup_enclave": "prod-veeam-hardened-immutable-vault",
        "backup_vendor": "Veeam Hardened Linux Repo + S3 ObjectLock",
        "non_ad_isolated_vlan": True,
        "user_smb_rdp_ssh_blocked": True,
        "immutable_airgap_mtls_sync": True,
        "console_pam_mfa_dual_custody": True,
        "bulk_delete_anomaly_siem": True,
    },
    {
        "backup_enclave": "legacy-ad-joined-smb-backup-nas",
        "backup_vendor": "Domain-Joined Windows SMB Share",
        "non_ad_isolated_vlan": False,
        "user_smb_rdp_ssh_blocked": False,
        "immutable_airgap_mtls_sync": False,
        "console_pam_mfa_dual_custody": False,
        "bulk_delete_anomaly_siem": False,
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


def audit_backup_ransomware_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BKP_ISO
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("non_ad_isolated_vlan", False):
            risk += 25
            notes.append("Backup repository is AD-joined or shares production server VLAN")
        if not item.get("user_smb_rdp_ssh_blocked", False):
            risk += 25
            notes.append("SMB/445, RDP or SSH reachable on backup repo from corporate VLANs")
        if not item.get("immutable_airgap_mtls_sync", False):
            risk += 20
            notes.append("Offsite vault lacks immutable object-lock or pull-only mTLS sync")
        if not item.get("console_pam_mfa_dual_custody", False):
            risk += 15
            notes.append("Backup console lacks PAM/MFA or dual-custody deletion guardrails")
        if not item.get("bulk_delete_anomaly_siem", False):
            risk += 15
            notes.append("Snapshot tampering / mass delete alerts not wired to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "backup_enclave": str(item.get("backup_enclave", "unknown")),
            "backup_vendor": str(item.get("backup_vendor", "unknown")),
            "non_ad_isolated_vlan": bool(item.get("non_ad_isolated_vlan", False)),
            "user_smb_rdp_ssh_blocked": bool(item.get("user_smb_rdp_ssh_blocked", False)),
            "immutable_airgap_mtls_sync": bool(item.get("immutable_airgap_mtls_sync", False)),
            "console_pam_mfa_dual_custody": bool(item.get("console_pam_mfa_dual_custody", False)),
            "bulk_delete_anomaly_siem": bool(item.get("bulk_delete_anomaly_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_nfs_smb_nas_backup_ransomware_vlan_auditor",
        "standards": ["NIST SP 800-53 CP-9", "CISA StopRansomware", "ISO 27001"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise NAS & Backup Repository Anti-Ransomware Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Enclave | Vendor | Non-AD VLAN | Block SMB/RDP | Immutable | PAM/MFA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['backup_enclave']} | {r['backup_vendor']} | "
            f"{'Yes' if r['non_ad_isolated_vlan'] else 'No'} | "
            f"{'Yes' if r['user_smb_rdp_ssh_blocked'] else 'No'} | "
            f"{'Yes' if r['immutable_airgap_mtls_sync'] else 'No'} | "
            f"{'Yes' if r['console_pam_mfa_dual_custody'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/nas-backup-repo-ransomware-isolation/audit")
async def api_audit_bkp_iso(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_backup_ransomware_isolation(body.get("items"))


@router.post("/network/nas-backup-repo-ransomware-isolation.md", response_class=PlainTextResponse)
async def md_audit_bkp_iso(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_backup_ransomware_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
